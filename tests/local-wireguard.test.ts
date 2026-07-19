import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterEach, describe, expect, test } from 'vitest';

import { loadVpnConfig } from '../src/config.js';
import {
  createWireGuardCommandRunner,
  ensureClientKeyPair,
  nodeLocalWireGuardFileSystem,
  promoteClientKeyPair,
  redactWireGuardText,
  renderMacosWgQuickProfile,
  stageClientKeyPair,
  writeProfile,
  type LocalWireGuardFileSystem,
  type WireGuardCommandRunner,
  type WireGuardCommandRunnerInput,
} from '../src/local-wireguard.js';

const privateKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const serverPublicKey = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';
const clientPublicKey = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=';
const secondPrivateKey = 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=';
const secondPublicKey = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF=';
const stateRoots: string[] = [];

afterEach(async () => {
  await Promise.all(
    stateRoots.splice(0).map(async (path) => {
      const { rm } = await import('node:fs/promises');
      await rm(dirname(path), { recursive: true, force: true });
    }),
  );
});

async function temporaryStateRoot(): Promise<string> {
  const parent = await mkdtemp(join(tmpdir(), 'aws-vpn-local-wireguard-'));
  const root = join(parent, 'state');
  stateRoots.push(root);
  return root;
}

class FakeRunner implements WireGuardCommandRunner {
  readonly calls: WireGuardCommandRunnerInput[] = [];

  constructor(
    private readonly responses: Array<{
      stdout: string;
      stderr: string;
      exitCode: number;
    }>,
  ) {}

  async run(input: WireGuardCommandRunnerInput) {
    this.calls.push(input);
    const response = this.responses.shift();
    if (response === undefined) {
      throw new Error('unexpected wg call');
    }
    return response;
  }
}

function successfulRunner(): FakeRunner {
  return new FakeRunner([
    { stdout: `${privateKey}\n`, stderr: '', exitCode: 0 },
    { stdout: `${clientPublicKey}\n`, stderr: '', exitCode: 0 },
  ]);
}

function derivationRunner(publicKey = clientPublicKey): FakeRunner {
  return new FakeRunner([
    { stdout: `${publicKey}\n`, stderr: '', exitCode: 0 },
  ]);
}

class PairAwareRunner implements WireGuardCommandRunner {
  readonly calls: WireGuardCommandRunnerInput[] = [];

  constructor(
    private readonly generatedPrivateKey: string,
    private readonly generationBarrier?: GenerationBarrier,
  ) {}

  async run(input: WireGuardCommandRunnerInput) {
    this.calls.push(input);
    if (input.args[0] === 'genkey') {
      await this.generationBarrier?.arrive();
      return {
        stdout: `${this.generatedPrivateKey}\n`,
        stderr: '',
        exitCode: 0,
      };
    }
    const publicKeyByPrivateKey = new Map([
      [privateKey, clientPublicKey],
      [secondPrivateKey, secondPublicKey],
    ]);
    const publicKey = publicKeyByPrivateKey.get(input.stdin ?? '');
    if (input.args[0] !== 'pubkey' || publicKey === undefined) {
      throw new Error('unexpected wg call');
    }
    return { stdout: `${publicKey}\n`, stderr: '', exitCode: 0 };
  }
}

class GenerationBarrier {
  private arrivals = 0;
  private readonly ready: Promise<void>;
  private readonly release: () => void;

  constructor(private readonly parties: number) {
    let release = (): void => undefined;
    this.ready = new Promise<void>((resolveReady) => {
      release = resolveReady;
    });
    this.release = release;
  }

  async arrive(): Promise<void> {
    this.arrivals += 1;
    if (this.arrivals === this.parties) {
      this.release();
    }
    await this.ready;
  }
}

async function createActivePair(stateRoot: string): Promise<void> {
  await ensureClientKeyPair({
    stateRoot,
    runner: successfulRunner(),
    generationId: () => 'generation-1',
  });
}

describe('renderMacosWgQuickProfile', () => {
  test('renders the exact default macOS full-tunnel profile', () => {
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    expect(
      renderMacosWgQuickProfile({
        config,
        clientPrivateKey: privateKey,
        serverPublicKey,
        endpointIpv4: '203.0.113.42',
      }),
    ).toBe(`[Interface]
PrivateKey = ${privateKey}
Address = 10.8.0.2/24, fd42:42:42::2/64
DNS = 1.1.1.1, 1.0.0.1
MTU = 1380

[Peer]
PublicKey = ${serverPublicKey}
Endpoint = 203.0.113.42:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`);
  });

  test('renders all custom network values and preserves keepalive zero', () => {
    const config = loadVpnConfig({
      env: {
        AWS_REGION: 'eu-west-1',
        VPN_TUNNEL_IPV4_CIDR: '10.44.0.0/24',
        VPN_TUNNEL_IPV6_CIDR: 'fd12:3456::/64',
        VPN_WG_PORT: '65535',
        VPN_MTU: '1500',
        VPN_PERSISTENT_KEEPALIVE_SECONDS: '0',
        VPN_DNS: '8.8.8.8,9.9.9.9,1.1.1.1',
      },
      loadDotenv: false,
    });

    const profile = renderMacosWgQuickProfile({
      config,
      clientPrivateKey: privateKey,
      serverPublicKey,
      endpointIpv4: '198.51.100.7',
    });

    expect(profile).toContain('Address = 10.44.0.2/24, fd12:3456::2/64');
    expect(profile).toContain('DNS = 8.8.8.8, 9.9.9.9, 1.1.1.1');
    expect(profile).toContain('MTU = 1500');
    expect(profile).toContain('Endpoint = 198.51.100.7:65535');
    expect(profile).toContain('PersistentKeepalive = 0');
    expect(profile.match(/^AllowedIPs = .*$/gm)).toEqual([
      'AllowedIPs = 0.0.0.0/0, ::/0',
    ]);
    expect(profile).not.toMatch(/^(Table|PostUp|PostDown|ListenPort)\s*=/m);
  });

  test.each([
    ['clientPrivateKey', 'not-a-key\nPostUp = unsafe'],
    ['serverPublicKey', 'not-a-key'],
    ['endpointIpv4', 'vpn.example.com'],
    ['endpointIpv4', '01.2.3.4'],
    ['endpointIpv4', '203.0.113.1\nPostUp = unsafe'],
  ] as const)('rejects unsafe %s before rendering', (field, value) => {
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    expect(() =>
      renderMacosWgQuickProfile({
        config,
        clientPrivateKey: privateKey,
        serverPublicKey,
        endpointIpv4: '203.0.113.42',
        [field]: value,
      }),
    ).toThrow(field);
  });

  test.each([
    ['wireguardPort', 0],
    ['wireguardMtu', 1200],
    ['persistentKeepaliveSeconds', -1],
    ['clientIpv4', '10.8.0.2\nDNS = 6.6.6.6'],
    ['clientIpv6', 'fd42:42:42::2\n[Peer]'],
    ['dnsServers', ['1.1.1.1', 'unsafe\nPostUp = true']],
    ['dnsServers', []],
  ] as const)('rejects forged config field %s', (field, value) => {
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    expect(() =>
      renderMacosWgQuickProfile({
        config: { ...config, [field]: value },
        clientPrivateKey: privateKey,
        serverPublicKey,
        endpointIpv4: '203.0.113.42',
      }),
    ).toThrow(field);
  });
});

describe('ensureClientKeyPair', () => {
  test('creates one atomic generation using genkey then stdin-only pubkey', async () => {
    const stateRoot = await temporaryStateRoot();
    const runner = successfulRunner();

    const result = await ensureClientKeyPair({
      stateRoot,
      runner,
      generationId: () => 'generation-1',
    });

    expect(result).toEqual({
      publicKey: clientPublicKey,
      generation: 'generation-1',
      created: true,
    });
    expect(JSON.stringify(result)).not.toContain(privateKey);
    expect(runner.calls).toEqual([
      { command: 'wg', args: ['genkey'] },
      { command: 'wg', args: ['pubkey'], stdin: privateKey },
    ]);
    expect((await lstat(stateRoot)).mode & 0o777).toBe(0o700);
    expect((await lstat(join(stateRoot, 'client-keys'))).mode & 0o777).toBe(
      0o700,
    );
    expect(
      (await lstat(join(stateRoot, 'client-keys/generation-1.json'))).mode &
        0o777,
    ).toBe(0o600);
    expect(
      (await lstat(join(stateRoot, 'current-client-key'))).mode & 0o777,
    ).toBe(0o600);

    const pointer = JSON.parse(
      await readFile(join(stateRoot, 'current-client-key'), 'utf8'),
    ) as unknown;
    const bundle = JSON.parse(
      await readFile(join(stateRoot, 'client-keys/generation-1.json'), 'utf8'),
    ) as unknown;
    expect(pointer).toEqual({ version: 1, generation: 'generation-1' });
    expect(bundle).toEqual({
      version: 1,
      generation: 'generation-1',
      privateKey,
      publicKey: clientPublicKey,
    });
    expect(
      (await readdir(stateRoot)).filter((name) => name.includes('.tmp-')),
    ).toEqual([]);
  });

  test('revalidates an existing pair through wg pubkey and repairs modes', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const pointerPath = join(stateRoot, 'current-client-key');
    const bundlePath = join(stateRoot, 'client-keys/generation-1.json');
    await chmod(stateRoot, 0o755);
    await chmod(join(stateRoot, 'client-keys'), 0o755);
    await chmod(pointerPath, 0o644);
    await chmod(bundlePath, 0o644);
    const runner = derivationRunner();

    await expect(ensureClientKeyPair({ stateRoot, runner })).resolves.toEqual({
      publicKey: clientPublicKey,
      generation: 'generation-1',
      created: false,
    });
    expect(runner.calls).toEqual([
      { command: 'wg', args: ['pubkey'], stdin: privateKey },
    ]);
    expect((await lstat(stateRoot)).mode & 0o777).toBe(0o700);
    expect((await lstat(join(stateRoot, 'client-keys'))).mode & 0o777).toBe(
      0o700,
    );
    expect((await lstat(pointerPath)).mode & 0o777).toBe(0o600);
    expect((await lstat(bundlePath)).mode & 0o777).toBe(0o600);
  });

  test('converges concurrent first use on one published key generation', async () => {
    const stateRoot = await temporaryStateRoot();
    const barrier = new GenerationBarrier(2);
    const firstRunner = new PairAwareRunner(privateKey, barrier);
    const secondRunner = new PairAwareRunner(secondPrivateKey, barrier);

    const results = await Promise.all([
      ensureClientKeyPair({
        stateRoot,
        runner: firstRunner,
        generationId: () => 'generation-1',
      }),
      ensureClientKeyPair({
        stateRoot,
        runner: secondRunner,
        generationId: () => 'generation-2',
      }),
    ]);

    expect(new Set(results.map((result) => result.generation)).size).toBe(1);
    expect(new Set(results.map((result) => result.publicKey)).size).toBe(1);
    expect(results.map((result) => result.created).sort()).toEqual([
      false,
      true,
    ]);
    expect(
      [...firstRunner.calls, ...secondRunner.calls].filter(
        (call) => call.args[0] === 'genkey',
      ),
    ).toHaveLength(2);
    expect(await readdir(join(stateRoot, 'client-keys'))).toHaveLength(1);
  }, 1_000);

  test.each(['symlink', 'directory', 'corrupt-json', 'malformed-key'] as const)(
    'fails closed for a %s current state',
    async (kind) => {
      const stateRoot = await temporaryStateRoot();
      await mkdir(join(stateRoot, 'client-keys'), {
        recursive: true,
        mode: 0o700,
      });
      const pointerPath = join(stateRoot, 'current-client-key');
      if (kind === 'symlink') {
        await writeFile(join(stateRoot, 'target'), '{"generation":"x"}\n');
        await symlink(join(stateRoot, 'target'), pointerPath);
      } else if (kind === 'directory') {
        await mkdir(pointerPath);
      } else if (kind === 'corrupt-json') {
        await writeFile(pointerPath, '{not json', { mode: 0o600 });
      } else {
        await writeFile(
          pointerPath,
          '{"version":1,"generation":"generation-1"}\n',
          {
            mode: 0o600,
          },
        );
        await writeFile(
          join(stateRoot, 'client-keys/generation-1.json'),
          JSON.stringify({
            version: 1,
            generation: 'generation-1',
            privateKey: 'malformed',
            publicKey: clientPublicKey,
          }),
          { mode: 0o600 },
        );
      }
      const runner = new FakeRunner([]);

      await expect(ensureClientKeyPair({ stateRoot, runner })).rejects.toThrow(
        /current-client-key|client key bundle/,
      );
      expect(runner.calls).toEqual([]);
    },
  );

  test('rejects a symlink client key bundle without invoking wg', async () => {
    const stateRoot = await temporaryStateRoot();
    const keysDirectory = join(stateRoot, 'client-keys');
    await mkdir(keysDirectory, { recursive: true, mode: 0o700 });
    await writeFile(
      join(stateRoot, 'current-client-key'),
      '{"version":1,"generation":"generation-1"}\n',
      { mode: 0o600 },
    );
    const target = join(stateRoot, 'bundle-target');
    await writeFile(target, '{}\n', { mode: 0o600 });
    await symlink(target, join(keysDirectory, 'generation-1.json'));
    const runner = new FakeRunner([]);

    await expect(ensureClientKeyPair({ stateRoot, runner })).rejects.toThrow(
      'client key bundle must be a regular file',
    );
    expect(runner.calls).toEqual([]);
  });

  test('rejects a symlink state root', async () => {
    const stateRoot = await temporaryStateRoot();
    const realRoot = join(dirname(stateRoot), 'real-state');
    await mkdir(realRoot);
    await symlink(realRoot, stateRoot);

    await expect(
      ensureClientKeyPair({ stateRoot, runner: new FakeRunner([]) }),
    ).rejects.toThrow('state root');
  });

  test.each([
    {
      name: 'legacy unversioned pointer',
      pointer: { generation: 'generation-1' },
      bundle: {
        version: 1,
        generation: 'generation-1',
        privateKey,
        publicKey: clientPublicKey,
      },
    },
    {
      name: 'unsupported pointer version',
      pointer: { version: 2, generation: 'generation-1' },
      bundle: {
        version: 1,
        generation: 'generation-1',
        privateKey,
        publicKey: clientPublicKey,
      },
    },
    {
      name: 'unsupported bundle version',
      pointer: { version: 1, generation: 'generation-1' },
      bundle: {
        version: 2,
        generation: 'generation-1',
        privateKey,
        publicKey: clientPublicKey,
      },
    },
    {
      name: 'unknown pointer field',
      pointer: { version: 1, generation: 'generation-1', extra: true },
      bundle: {
        version: 1,
        generation: 'generation-1',
        privateKey,
        publicKey: clientPublicKey,
      },
    },
  ])('fails closed for $name', async ({ pointer, bundle }) => {
    const stateRoot = await temporaryStateRoot();
    await mkdir(join(stateRoot, 'client-keys'), {
      recursive: true,
      mode: 0o700,
    });
    await writeFile(
      join(stateRoot, 'current-client-key'),
      `${JSON.stringify(pointer)}\n`,
      { mode: 0o600 },
    );
    await writeFile(
      join(stateRoot, 'client-keys/generation-1.json'),
      `${JSON.stringify(bundle)}\n`,
      { mode: 0o600 },
    );
    const runner = new FakeRunner([]);

    await expect(ensureClientKeyPair({ stateRoot, runner })).rejects.toThrow(
      /version|malformed/,
    );
    expect(runner.calls).toEqual([]);
  });

  test('rejects a stored public key that does not derive from its private key', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const derivedPublicKey = 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=';
    const runner = derivationRunner(derivedPublicKey);

    await expect(ensureClientKeyPair({ stateRoot, runner })).rejects.toThrow(
      'stored client key pair does not match',
    );
    expect(runner.calls).toEqual([
      { command: 'wg', args: ['pubkey'], stdin: privateKey },
    ]);
  });

  test('rejects a stored pair when public-key derivation fails', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const runner = new FakeRunner([
      { stdout: '', stderr: privateKey, exitCode: 1 },
    ]);

    try {
      await ensureClientKeyPair({ stateRoot, runner });
      throw new Error('expected stored-pair validation to fail');
    } catch (error) {
      expect(String(error)).toContain('wg pubkey failed');
      expect(String(error)).not.toContain(privateKey);
    }
  });

  test.each([
    {
      name: 'genkey non-zero exit',
      responses: [{ stdout: '', stderr: privateKey, exitCode: 1 }],
      message: 'wg genkey failed',
    },
    {
      name: 'empty genkey output',
      responses: [{ stdout: '\n', stderr: '', exitCode: 0 }],
      message: 'wg genkey returned a malformed key',
    },
    {
      name: 'multiline genkey output',
      responses: [
        {
          stdout: `${privateKey}\n${clientPublicKey}\n`,
          stderr: '',
          exitCode: 0,
        },
      ],
      message: 'wg genkey returned a malformed key',
    },
    {
      name: 'pubkey non-zero exit',
      responses: [
        { stdout: `${privateKey}\n`, stderr: '', exitCode: 0 },
        { stdout: '', stderr: privateKey, exitCode: 1 },
      ],
      message: 'wg pubkey failed',
    },
    {
      name: 'malformed pubkey output',
      responses: [
        { stdout: `${privateKey}\n`, stderr: '', exitCode: 0 },
        { stdout: 'not-a-public-key\n', stderr: '', exitCode: 0 },
      ],
      message: 'wg pubkey returned a malformed key',
    },
  ])('does not publish state when $name', async ({ responses, message }) => {
    const stateRoot = await temporaryStateRoot();

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: new FakeRunner(responses),
        generationId: () => 'generation-1',
      }),
    ).rejects.toThrow(message);
    await expect(
      lstat(join(stateRoot, 'current-client-key')),
    ).rejects.toMatchObject({
      code: 'ENOENT',
    });
    expect(
      (await readdir(stateRoot)).filter((name) => name.includes('.tmp-')),
    ).toEqual([]);
  });

  test('reports an unavailable wg executable without exposing command details', async () => {
    const stateRoot = await temporaryStateRoot();
    const runner: WireGuardCommandRunner = {
      run: async () => {
        const error = new Error(
          `spawn wg ENOENT ${privateKey}`,
        ) as NodeJS.ErrnoException;
        error.code = 'ENOENT';
        throw error;
      },
    };

    await expect(ensureClientKeyPair({ stateRoot, runner })).rejects.toThrow(
      'wg executable was not found',
    );
    try {
      await ensureClientKeyPair({ stateRoot, runner });
    } catch (error) {
      expect(String(error)).not.toContain(privateKey);
    }
  });

  test('recovers from a crash after bundle creation without blocking future first use', async () => {
    const stateRoot = await temporaryStateRoot();
    const pointerPath = join(stateRoot, 'current-client-key');
    const fileSystem: LocalWireGuardFileSystem = {
      ...nodeLocalWireGuardFileSystem,
      link: async (source, destination) => {
        if (destination === pointerPath) {
          throw new Error('injected pointer promotion failure');
        }
        await nodeLocalWireGuardFileSystem.link(source, destination);
      },
    };

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: successfulRunner(),
        generationId: () => 'generation-1',
        fileSystem,
      }),
    ).rejects.toThrow('Unable to atomically write current-client-key pointer');
    await expect(lstat(pointerPath)).rejects.toMatchObject({ code: 'ENOENT' });
    const bundle = JSON.parse(
      await readFile(join(stateRoot, 'client-keys/generation-1.json'), 'utf8'),
    ) as Record<string, unknown>;
    expect(bundle['generation']).toBe('generation-1');
    expect(bundle['version']).toBe(1);
    expect(bundle['privateKey']).toBe(privateKey);
    expect(bundle['publicKey']).toBe(clientPublicKey);
    expect(
      (await readdir(stateRoot)).filter((name) => name.includes('.tmp-')),
    ).toEqual([]);

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: new FakeRunner([
          { stdout: `${secondPrivateKey}\n`, stderr: '', exitCode: 0 },
          { stdout: `${secondPublicKey}\n`, stderr: '', exitCode: 0 },
        ]),
        generationId: () => 'generation-2',
      }),
    ).resolves.toEqual({
      publicKey: secondPublicKey,
      generation: 'generation-2',
      created: true,
    });
    expect((await readdir(join(stateRoot, 'client-keys'))).sort()).toEqual([
      'generation-1.json',
      'generation-2.json',
    ]);
  });

  test('tolerates an unrelated valid orphan and publishes a new generation', async () => {
    const stateRoot = await temporaryStateRoot();
    const keysDirectory = join(stateRoot, 'client-keys');
    await mkdir(keysDirectory, { recursive: true, mode: 0o700 });
    await writeFile(
      join(keysDirectory, 'orphan.json'),
      `${JSON.stringify({
        version: 1,
        generation: 'orphan',
        privateKey,
        publicKey: clientPublicKey,
      })}\n`,
      { mode: 0o600 },
    );

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: new FakeRunner([
          { stdout: `${secondPrivateKey}\n`, stderr: '', exitCode: 0 },
          { stdout: `${secondPublicKey}\n`, stderr: '', exitCode: 0 },
        ]),
        generationId: () => 'generation-2',
      }),
    ).resolves.toEqual({
      publicKey: secondPublicKey,
      generation: 'generation-2',
      created: true,
    });
    expect((await readdir(keysDirectory)).sort()).toEqual([
      'generation-2.json',
      'orphan.json',
    ]);
  });

  test('preserves an existing generation byte-for-byte on an id collision', async () => {
    const stateRoot = await temporaryStateRoot();
    const keysDirectory = join(stateRoot, 'client-keys');
    const bundlePath = join(keysDirectory, 'generation-1.json');
    const oldBundle = '{"known":"generation"}\n';
    await mkdir(keysDirectory, { recursive: true, mode: 0o700 });
    await writeFile(bundlePath, oldBundle, { mode: 0o600 });
    const runner = new FakeRunner([]);

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner,
        generationId: () => 'generation-1',
      }),
    ).rejects.toThrow('client key generation bundle already exists');
    expect(await readFile(bundlePath, 'utf8')).toBe(oldBundle);
    expect(runner.calls).toEqual([]);
  });

  test('never replaces a generation created after the collision precheck', async () => {
    const stateRoot = await temporaryStateRoot();
    const bundlePath = join(stateRoot, 'client-keys', 'generation-race.json');
    const competingBundle = 'competing-process-won\n';
    let injectedRace = false;
    const fileSystem: LocalWireGuardFileSystem = {
      ...nodeLocalWireGuardFileSystem,
      link: async (source, destination) => {
        if (destination === bundlePath && !injectedRace) {
          injectedRace = true;
          await writeFile(destination, competingBundle, { mode: 0o600 });
        }
        await nodeLocalWireGuardFileSystem.link(source, destination);
      },
    };

    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: successfulRunner(),
        generationId: () => 'generation-race',
        fileSystem,
      }),
    ).rejects.toThrow('client key generation bundle already exists');
    expect(await readFile(bundlePath, 'utf8')).toBe(competingBundle);
    await expect(
      lstat(join(stateRoot, 'current-client-key')),
    ).rejects.toMatchObject({ code: 'ENOENT' });
    expect(
      (await readdir(join(stateRoot, 'client-keys'))).filter((name) =>
        name.includes('.tmp-'),
      ),
    ).toEqual([]);
  });
});

describe('staged client key rotation', () => {
  test('stages a new bundle without changing the active generation, then promotes atomically', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);

    const staged = await stageClientKeyPair({
      stateRoot,
      runner: new FakeRunner([
        { stdout: `${secondPrivateKey}\n`, stderr: '', exitCode: 0 },
        { stdout: `${secondPublicKey}\n`, stderr: '', exitCode: 0 },
      ]),
      generationId: () => 'generation-2',
    });

    expect(staged).toEqual({
      publicKey: secondPublicKey,
      generation: 'generation-2',
    });
    await expect(
      ensureClientKeyPair({ stateRoot, runner: derivationRunner() }),
    ).resolves.toMatchObject({
      publicKey: clientPublicKey,
      generation: 'generation-1',
      created: false,
    });

    await expect(
      promoteClientKeyPair({
        stateRoot,
        runner: derivationRunner(secondPublicKey),
        generation: 'generation-2',
      }),
    ).resolves.toEqual({
      publicKey: secondPublicKey,
      generation: 'generation-2',
    });
    await expect(
      ensureClientKeyPair({
        stateRoot,
        runner: derivationRunner(secondPublicKey),
      }),
    ).resolves.toMatchObject({
      publicKey: secondPublicKey,
      generation: 'generation-2',
      created: false,
    });
  });

  test('can promote the previous generation after a failed external rotation stage', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    await stageClientKeyPair({
      stateRoot,
      runner: new FakeRunner([
        { stdout: `${secondPrivateKey}\n`, stderr: '', exitCode: 0 },
        { stdout: `${secondPublicKey}\n`, stderr: '', exitCode: 0 },
      ]),
      generationId: () => 'generation-2',
    });
    await promoteClientKeyPair({
      stateRoot,
      runner: derivationRunner(secondPublicKey),
      generation: 'generation-2',
    });

    await expect(
      promoteClientKeyPair({
        stateRoot,
        runner: derivationRunner(clientPublicKey),
        generation: 'generation-1',
      }),
    ).resolves.toEqual({
      publicKey: clientPublicKey,
      generation: 'generation-1',
    });
  });

  test('does not replace the active pointer when staged generation validation fails', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);

    await expect(
      promoteClientKeyPair({
        stateRoot,
        runner: derivationRunner(),
        generation: 'missing-generation',
      }),
    ).rejects.toThrow('client key bundle is missing');
    await expect(
      ensureClientKeyPair({ stateRoot, runner: derivationRunner() }),
    ).resolves.toMatchObject({
      publicKey: clientPublicKey,
      generation: 'generation-1',
    });
  });
});

describe('createWireGuardCommandRunner', () => {
  test('waits for close and escalates TERM to KILL for a timed-out command', async () => {
    const parent = await mkdtemp(join(tmpdir(), 'aws-vpn-wg-runner-'));
    stateRoots.push(join(parent, 'cleanup-marker'));
    const executable = join(parent, 'wg');
    await writeFile(
      executable,
      "#!/usr/bin/env node\nprocess.on('SIGTERM', () => {});\nsetInterval(() => {}, 1000);\n",
      { mode: 0o700 },
    );
    const oldPath = process.env['PATH'];
    process.env['PATH'] = `${parent}:${oldPath ?? ''}`;

    try {
      const startedAt = Date.now();
      await expect(
        createWireGuardCommandRunner(64 * 1024, 500, 50).run({
          command: 'wg',
          args: ['genkey'],
        }),
      ).rejects.toThrow('wg command timed out after 500ms');
      expect(Date.now() - startedAt).toBeGreaterThanOrEqual(530);
      expect(Date.now() - startedAt).toBeLessThan(1_500);
    } finally {
      if (oldPath === undefined) {
        delete process.env['PATH'];
      } else {
        process.env['PATH'] = oldPath;
      }
    }
  });

  test('terminates an output-flooding command and rejects only after close', async () => {
    const parent = await mkdtemp(join(tmpdir(), 'aws-vpn-wg-output-'));
    stateRoots.push(join(parent, 'cleanup-marker'));
    const executable = join(parent, 'wg');
    await writeFile(
      executable,
      "#!/bin/sh\ntrap '' TERM\nwhile :; do printf 'xxxxxxxxxxxxxxxx'; done\n",
      { mode: 0o700 },
    );
    const oldPath = process.env['PATH'];
    process.env['PATH'] = `${parent}:${oldPath ?? ''}`;

    try {
      const startedAt = Date.now();
      await expect(
        createWireGuardCommandRunner(32, 1_000, 30).run({
          command: 'wg',
          args: ['genkey'],
        }),
      ).rejects.toThrow('wg command exceeded its output limit');
      expect(Date.now() - startedAt).toBeGreaterThanOrEqual(20);
      expect(Date.now() - startedAt).toBeLessThan(1_000);
    } finally {
      if (oldPath === undefined) {
        delete process.env['PATH'];
      } else {
        process.env['PATH'] = oldPath;
      }
    }
  });
});

describe('writeProfile', () => {
  test('writes a mode-0600 profile from the active pair and returns no secret', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    const result = await writeProfile({
      stateRoot,
      config,
      serverPublicKey,
      endpointIpv4: '203.0.113.42',
      runner: derivationRunner(),
    });

    expect(result).toEqual({ path: join(stateRoot, 'wg0.conf') });
    expect(JSON.stringify(result)).not.toContain(privateKey);
    expect((await lstat(result.path)).mode & 0o777).toBe(0o600);
    const profile = await readFile(result.path, 'utf8');
    expect(profile).toContain(`PrivateKey = ${privateKey}`);
    expect(profile).toContain('AllowedIPs = 0.0.0.0/0, ::/0');
  });

  test('atomically refreshes only the endpoint-dependent profile content', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });
    const first = await writeProfile({
      stateRoot,
      config,
      serverPublicKey,
      endpointIpv4: '203.0.113.42',
      runner: derivationRunner(),
    });
    const oldProfile = await readFile(first.path, 'utf8');

    await writeProfile({
      stateRoot,
      config,
      serverPublicKey,
      endpointIpv4: '198.51.100.7',
      runner: derivationRunner(),
    });

    const newProfile = await readFile(first.path, 'utf8');
    expect(newProfile).toBe(
      oldProfile.replace('203.0.113.42:51820', '198.51.100.7:51820'),
    );
    expect((await lstat(first.path)).mode & 0o777).toBe(0o600);
  });

  test('preserves the old profile and cleans its temp file when rename fails', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const profilePath = join(stateRoot, 'wg0.conf');
    const oldProfile = 'known-good-profile\n';
    await writeFile(profilePath, oldProfile, { mode: 0o600 });
    const fileSystem: LocalWireGuardFileSystem = {
      ...nodeLocalWireGuardFileSystem,
      rename: async (source, destination) => {
        if (destination === profilePath) {
          throw new Error('injected rename failure');
        }
        await nodeLocalWireGuardFileSystem.rename(source, destination);
      },
    };
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    await expect(
      writeProfile({
        stateRoot,
        config,
        serverPublicKey,
        endpointIpv4: '198.51.100.7',
        fileSystem,
        runner: derivationRunner(),
      }),
    ).rejects.toThrow('Unable to atomically write WireGuard profile');
    expect(await readFile(profilePath, 'utf8')).toBe(oldProfile);
    expect(
      (await readdir(stateRoot)).filter((name) => name.includes('.tmp-')),
    ).toEqual([]);
  });

  test('reports that replacement succeeded when directory fsync fails', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const profilePath = join(stateRoot, 'wg0.conf');
    await writeFile(profilePath, 'old-profile\n', { mode: 0o600 });
    const fileSystem: LocalWireGuardFileSystem = {
      ...nodeLocalWireGuardFileSystem,
      open: async (path, flags, mode) => {
        const handle = await nodeLocalWireGuardFileSystem.open(
          path,
          flags,
          mode,
        );
        if (path !== stateRoot || flags !== 'r') {
          return handle;
        }
        return {
          writeFile: (data, options) => handle.writeFile(data, options),
          sync: async () => {
            throw new Error('injected directory fsync failure');
          },
          close: () => handle.close(),
        };
      },
    };
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    await expect(
      writeProfile({
        stateRoot,
        config,
        serverPublicKey,
        endpointIpv4: '198.51.100.7',
        fileSystem,
        runner: derivationRunner(),
      }),
    ).rejects.toThrow(
      'WireGuard profile wg0.conf was replaced, but directory durability is uncertain',
    );
    expect(await readFile(profilePath, 'utf8')).toContain(
      'Endpoint = 198.51.100.7:51820',
    );
    expect((await lstat(profilePath)).mode & 0o777).toBe(0o600);
  });

  test('rejects unsafe profile input before creating a temp file', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });
    const before = await readdir(stateRoot);

    await expect(
      writeProfile({
        stateRoot,
        config,
        serverPublicKey: `${serverPublicKey}\nPostUp = unsafe`,
        endpointIpv4: '198.51.100.7',
        runner: derivationRunner(),
      }),
    ).rejects.toThrow('serverPublicKey');
    expect(await readdir(stateRoot)).toEqual(before);
  });

  test('rejects an existing symlink profile rather than replacing its target', async () => {
    const stateRoot = await temporaryStateRoot();
    await createActivePair(stateRoot);
    const target = join(dirname(stateRoot), 'outside-profile');
    await writeFile(target, 'outside\n');
    await symlink(target, join(stateRoot, 'wg0.conf'));
    const config = loadVpnConfig({
      env: { AWS_REGION: 'eu-west-1' },
      loadDotenv: false,
    });

    await expect(
      writeProfile({
        stateRoot,
        config,
        serverPublicKey,
        endpointIpv4: '198.51.100.7',
        runner: derivationRunner(),
      }),
    ).rejects.toThrow('wg0.conf');
    expect(await readFile(target, 'utf8')).toBe('outside\n');
  });
});

describe('redactWireGuardText', () => {
  test('redacts private-key assignments and raw WireGuard-shaped keys', () => {
    const input = `failure: ${privateKey}\nPrivateKey = short-but-secret\nPublicKey = ${serverPublicKey}`;
    const redacted = redactWireGuardText(input);

    expect(redacted).not.toContain(privateKey);
    expect(redacted).not.toContain(serverPublicKey);
    expect(redacted).not.toContain('short-but-secret');
    expect(redacted.match(/\[REDACTED\]/g)?.length).toBe(3);
  });
});
