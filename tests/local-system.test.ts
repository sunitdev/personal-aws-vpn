import { existsSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

import {
  MacLocalSystemAdapter,
  type LocalCommandInput,
  type LocalCommandResult,
  type LocalCommandRunner,
  type LocalPathInspector,
  type LocalPathMetadata,
} from '../src/local-system.js';

class FakeRunner implements LocalCommandRunner {
  readonly calls: LocalCommandInput[] = [];

  constructor(private readonly responses: LocalCommandResult[]) {}

  async run(input: LocalCommandInput): Promise<LocalCommandResult> {
    this.calls.push(input);
    const response = this.responses.shift();
    if (response === undefined) {
      throw new Error('unexpected command');
    }
    return response;
  }
}

const ok = (stdout = ''): LocalCommandResult => ({
  stdout,
  stderr: '',
  exitCode: 0,
});

const missing = (stderr = 'missing'): LocalCommandResult => ({
  stdout: '',
  stderr,
  exitCode: 1,
});

class FakePathInspector implements LocalPathInspector {
  readonly calls: string[] = [];

  constructor(
    private readonly responses: Record<
      string,
      Array<LocalPathMetadata | undefined>
    >,
  ) {}

  async inspect(path: string): Promise<LocalPathMetadata | undefined> {
    this.calls.push(path);
    return this.responses[path]?.shift();
  }
}

const file = (mtimeMs = 1_000, mode = 0o600): LocalPathMetadata => ({
  kind: 'file',
  mtimeMs,
  mode,
});

const socket = (mtimeMs = 1_000): LocalPathMetadata => ({
  kind: 'socket',
  mtimeMs,
});

const executablePaths = {
  pnpm: '/opt/homebrew/bin/pnpm',
  wg: '/opt/homebrew/bin/wg',
  'wg-quick': '/opt/homebrew/bin/wg-quick',
};

describe('MacLocalSystemAdapter', () => {
  test('checks macOS and exact prerequisite executables', async () => {
    const runner = new FakeRunner([
      ok('/opt/homebrew/bin/pnpm\n'),
      ok('/opt/homebrew/bin/wg\n'),
      ok('/opt/homebrew/bin/wg-quick\n'),
    ]);
    const adapter = new MacLocalSystemAdapter({ runner, platform: 'darwin' });

    await adapter.checkPrerequisites(['pnpm', 'wg', 'wg-quick']);

    expect(runner.calls).toEqual([
      {
        command: '/usr/bin/which',
        args: ['pnpm'],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/which',
        args: ['wg'],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/which',
        args: ['wg-quick'],
        timeoutMs: 5_000,
      },
    ]);
  });

  test('rejects unsupported platforms and missing prerequisites', async () => {
    await expect(
      new MacLocalSystemAdapter({
        runner: new FakeRunner([]),
        platform: 'linux',
      }).checkPrerequisites(['wg']),
    ).rejects.toThrow('macOS');

    await expect(
      new MacLocalSystemAdapter({
        runner: new FakeRunner([{ stdout: '', stderr: '', exitCode: 1 }]),
        platform: 'darwin',
      }).checkPrerequisites(['wg']),
    ).rejects.toThrow('Required executable wg was not found');
  });

  test('runs CDK with argument arrays and inherited interactive stdio', async () => {
    const runner = new FakeRunner([ok()]);
    const adapter = new MacLocalSystemAdapter({
      runner,
      platform: 'darwin',
      executablePaths,
    });

    await adapter.runCdk({
      args: ['deploy', 'personal-vpn', '--require-approval', 'broadening'],
      env: { AWS_REGION: 'eu-west-1' },
    });

    const outputDirectory = runner.calls[0]?.args[3];
    expect(outputDirectory).toEqual(expect.stringContaining('personal-aws-vpn-cdk-'));
    expect(existsSync(String(outputDirectory))).toBe(false);
    expect(runner.calls).toEqual([
      {
        command: '/opt/homebrew/bin/pnpm',
        args: [
          'exec',
          'cdk',
          '--output',
          outputDirectory,
          'deploy',
          'personal-vpn',
          '--require-approval',
          'broadening',
        ],
        env: { AWS_REGION: 'eu-west-1' },
        interactive: true,
        inheritOutput: true,
        timeoutMs: 1_800_000,
      },
    ]);
  });

  test('connects once and disconnects the mapped Darwin interface once with absolute executables', async () => {
    const disconnectedThenConnected = new FakeRunner([
      ok(),
      missing(),
      ok(),
      ok(),
      ok(),
      ok('Regular File\t1000\n'),
      ok('utun7\n'),
      ok('Socket\t1000\n'),
      ok(`${'B'.repeat(43)}=\t1999900\n`),
      ok(),
      ok(),
    ]);
    const pathInspector = new FakePathInspector({
      '/repo/.state/wg0.conf': [file()],
    });
    const adapter = new MacLocalSystemAdapter({
      runner: disconnectedThenConnected,
      pathInspector,
      platform: 'darwin',
      executablePaths,
    });

    await adapter.connect('/repo/.state/wg0.conf');
    await adapter.disconnect('/repo/.state/wg0.conf');

    expect(disconnectedThenConnected.calls).toEqual([
      {
        command: '/usr/bin/sudo',
        args: ['-v'],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/usr/bin/stat',
          '-f',
          '%HT\t%m',
          '/var/run/wireguard/wg0.name',
        ],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/sudo',
        args: ['-v'],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/usr/bin/env',
          'PATH=/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/usr/bin:/bin',
          '/opt/homebrew/bin/wg-quick',
          'up',
          '/repo/.state/wg0.conf',
        ],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
      {
        command: '/usr/bin/sudo',
        args: ['-v'],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/usr/bin/stat',
          '-f',
          '%HT\t%m',
          '/var/run/wireguard/wg0.name',
        ],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/sudo',
        args: ['-n', '--', '/bin/cat', '/var/run/wireguard/wg0.name'],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/usr/bin/stat',
          '-f',
          '%HT\t%m',
          '/var/run/wireguard/utun7.sock',
        ],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/opt/homebrew/bin/wg',
          'show',
          'utun7',
          'latest-handshakes',
        ],
        timeoutMs: 5_000,
      },
      {
        command: '/usr/bin/sudo',
        args: ['-v'],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
      {
        command: '/usr/bin/sudo',
        args: [
          '-n',
          '--',
          '/usr/bin/env',
          'PATH=/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/usr/bin:/bin',
          '/opt/homebrew/bin/wg-quick',
          'down',
          '/repo/.state/wg0.conf',
        ],
        interactive: true,
        inheritOutput: true,
        timeoutMs: 60_000,
      },
    ]);
    expect(pathInspector.calls).toEqual(['/repo/.state/wg0.conf']);
  });

  test('parses the mapped interface handshake without returning public keys', async () => {
    const publicKey = `${'B'.repeat(43)}=`;
    const runner = new FakeRunner([
      ok(),
      ok('Regular File\t1\n'),
      ok('utun3\n'),
      ok('Socket\t1\n'),
      ok(`${publicKey}\t1999900\n`),
    ]);
    const adapter = new MacLocalSystemAdapter({
      runner,
      pathInspector: new FakePathInspector({
        '/var/run/wireguard/wg0.name': [file()],
        '/var/run/wireguard/utun3.sock': [socket()],
      }),
      platform: 'darwin',
      executablePaths,
    });

    const result = await adapter.inspectTunnel('/repo/.state/wg0.conf');

    expect(result).toEqual({
      connected: true,
      latestHandshakeEpochSeconds: 1_999_900,
    });
    expect(JSON.stringify(result)).not.toContain(publicKey);
  });

  test('throws when a mapped tunnel cannot be inspected', async () => {
    const runner = new FakeRunner([
      ok(),
      ok('Regular File\t1\n'),
      ok('utun3\n'),
      ok('Socket\t1\n'),
      { stdout: '', stderr: 'permission denied', exitCode: 1 },
    ]);
    const adapter = new MacLocalSystemAdapter({
      runner,
      pathInspector: new FakePathInspector({
        '/var/run/wireguard/wg0.name': [file()],
        '/var/run/wireguard/utun3.sock': [socket()],
      }),
      platform: 'darwin',
      executablePaths,
    });

    await expect(
      adapter.inspectTunnel('/repo/.state/wg0.conf'),
    ).rejects.toThrow('Unable to inspect WireGuard tunnel handshakes');
  });

  test('treats stale Darwin mapping/socket pairs as disconnected', async () => {
    const runner = new FakeRunner([
      ok(),
      ok('Regular File\t1\n'),
      ok('utun3\n'),
      ok('Socket\t3\n'),
    ]);
    const adapter = new MacLocalSystemAdapter({
      runner,
      pathInspector: new FakePathInspector({
        '/var/run/wireguard/wg0.name': [file(1_000)],
        '/var/run/wireguard/utun3.sock': [socket(3_100)],
      }),
      platform: 'darwin',
      executablePaths,
    });

    await expect(
      adapter.inspectTunnel('/repo/.state/wg0.conf'),
    ).resolves.toEqual({
      connected: false,
    });
    expect(runner.calls).toHaveLength(4);
  });

  test('rejects insecure profile permissions before connecting', async () => {
    const runner = new FakeRunner([]);
    const adapter = new MacLocalSystemAdapter({
      runner,
      pathInspector: new FakePathInspector({
        '/repo/.state/wg0.conf': [file(1_000, 0o644)],
      }),
      platform: 'darwin',
      executablePaths,
    });

    await expect(adapter.connect('/repo/.state/wg0.conf')).rejects.toThrow(
      '0600 permissions',
    );
    expect(runner.calls).toEqual([]);
  });

  test('uses bounded macOS DNS and curl probes', async () => {
    const runner = new FakeRunner([
      ok('name: example.com\nip_address: 93.184.216.34\n'),
      ok('198.51.100.22\n'),
      { stdout: '', stderr: 'network unreachable', exitCode: 7 },
    ]);
    const adapter = new MacLocalSystemAdapter({ runner, platform: 'darwin' });

    await expect(adapter.resolveDns('example.com')).resolves.toBe(true);
    await expect(
      adapter.fetchIpv4('https://checkip.amazonaws.com'),
    ).resolves.toBe('198.51.100.22');
    await expect(adapter.canReachIpv6('https://api6.ipify.org')).resolves.toBe(
      false,
    );

    expect(runner.calls).toEqual([
      {
        command: '/usr/bin/dscacheutil',
        args: ['-q', 'host', '-a', 'name', 'example.com'],
        timeoutMs: 10_000,
      },
      {
        command: '/usr/bin/curl',
        args: [
          '--fail',
          '--silent',
          '--show-error',
          '--ipv4',
          '--connect-timeout',
          '5',
          '--max-time',
          '10',
          'https://checkip.amazonaws.com',
        ],
        timeoutMs: 12_000,
      },
      {
        command: '/usr/bin/curl',
        args: [
          '--fail',
          '--silent',
          '--show-error',
          '--ipv6',
          '--connect-timeout',
          '5',
          '--max-time',
          '10',
          'https://api6.ipify.org',
        ],
        timeoutMs: 12_000,
      },
    ]);
  });

  test('rejects unsafe logical profile names and probe inputs before commands', async () => {
    const runner = new FakeRunner([]);
    const adapter = new MacLocalSystemAdapter({ runner, platform: 'darwin' });

    await expect(
      adapter.inspectTunnel('/repo/.state/unsafe name.conf'),
    ).rejects.toThrow('profile filename');
    await expect(adapter.resolveDns('example.com\nunsafe')).rejects.toThrow(
      'hostname',
    );
    await expect(adapter.fetchIpv4('http://example.com')).rejects.toThrow(
      'HTTPS URL',
    );
    expect(runner.calls).toEqual([]);
  });
});
