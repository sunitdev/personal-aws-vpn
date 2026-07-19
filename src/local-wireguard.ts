import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { Stats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import * as nodeFs from 'node:fs/promises';
import { z } from 'zod';
import type { VpnConfig } from './config.js';
import { isIPv6 } from 'node:net';
import { dirname, join, resolve } from 'node:path';

export interface WireGuardCommandRunnerInput {
  command: 'wg';
  args: readonly string[];
  stdin?: string;
}

export interface WireGuardCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface WireGuardCommandRunner {
  run(input: WireGuardCommandRunnerInput): Promise<WireGuardCommandResult>;
}

export interface LocalWireGuardFileHandle {
  writeFile(
    data: string,
    options?: { encoding?: BufferEncoding },
  ): Promise<unknown>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

export interface LocalWireGuardFileSystem {
  lstat(path: string): Promise<Stats>;
  mkdir(
    path: string,
    options: { recursive?: boolean; mode?: number },
  ): Promise<string | undefined>;
  chmod(path: string, mode: number): Promise<void>;
  readFile(path: string, encoding: 'utf8'): Promise<string>;
  open(
    path: string,
    flags: string,
    mode?: number,
  ): Promise<LocalWireGuardFileHandle>;
  link(source: string, destination: string): Promise<void>;
  rename(source: string, destination: string): Promise<void>;
  unlink(path: string): Promise<void>;
}

export const nodeLocalWireGuardFileSystem: LocalWireGuardFileSystem = {
  lstat: (path) => nodeFs.lstat(path),
  mkdir: (path, options) => nodeFs.mkdir(path, options),
  chmod: (path, mode) => nodeFs.chmod(path, mode),
  readFile: (path, encoding) => nodeFs.readFile(path, encoding),
  open: (path, flags, mode) =>
    nodeFs.open(path, flags, mode) as Promise<FileHandle>,
  link: (source, destination) => nodeFs.link(source, destination),
  rename: (source, destination) => nodeFs.rename(source, destination),
  unlink: (path) => nodeFs.unlink(path),
};

export interface EnsureClientKeyPairOptions {
  stateRoot?: string;
  runner?: WireGuardCommandRunner;
  generationId?: () => string;
  fileSystem?: LocalWireGuardFileSystem;
}

export interface EnsureClientKeyPairResult {
  publicKey: string;
  generation: string;
  created: boolean;
}

export type StageClientKeyPairOptions = EnsureClientKeyPairOptions;

export interface StageClientKeyPairResult {
  publicKey: string;
  generation: string;
}

export interface PromoteClientKeyPairOptions {
  generation: string;
  stateRoot?: string;
  runner?: WireGuardCommandRunner;
  fileSystem?: LocalWireGuardFileSystem;
}

export interface PromoteClientKeyPairResult {
  publicKey: string;
  generation: string;
}

export interface WriteProfileInput {
  config: VpnConfig;
  serverPublicKey: string;
  endpointIpv4: string;
  stateRoot?: string;
  fileSystem?: LocalWireGuardFileSystem;
  runner?: WireGuardCommandRunner;
}

export interface RenderMacosWgQuickProfileInput {
  config: VpnConfig;
  clientPrivateKey: string;
  serverPublicKey: string;
  endpointIpv4: string;
}

export function renderMacosWgQuickProfile(
  input: RenderMacosWgQuickProfileInput,
): string {
  validateWireGuardKey('clientPrivateKey', input.clientPrivateKey);
  validateWireGuardKey('serverPublicKey', input.serverPublicKey);
  validateIpv4('endpointIpv4', input.endpointIpv4);
  validateIpv4('clientIpv4', input.config.clientIpv4);
  if (
    !isSafeValue(input.config.clientIpv6) ||
    !isIPv6(input.config.clientIpv6)
  ) {
    invalid('clientIpv6', 'must be an IPv6 address');
  }
  if (input.config.dnsServers.length === 0) {
    invalid('dnsServers', 'must contain at least one IPv4 address');
  }
  for (const dnsServer of input.config.dnsServers) {
    validateIpv4('dnsServers', dnsServer);
  }
  validateInteger('wireguardPort', input.config.wireguardPort, 1, 65535);
  validateInteger('wireguardMtu', input.config.wireguardMtu, 1280, 1500);
  validateInteger(
    'persistentKeepaliveSeconds',
    input.config.persistentKeepaliveSeconds,
    0,
    65535,
  );

  return `[Interface]
PrivateKey = ${input.clientPrivateKey}
Address = ${input.config.clientIpv4}/24, ${input.config.clientIpv6}/64
DNS = ${input.config.dnsServers.join(', ')}
MTU = ${input.config.wireguardMtu}

[Peer]
PublicKey = ${input.serverPublicKey}
Endpoint = ${input.endpointIpv4}:${input.config.wireguardPort}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = ${input.config.persistentKeepaliveSeconds}
`;
}

const wireGuardKeyPattern = /^[A-Za-z0-9+/]{43}=$/;
const generationPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const stateDirectoryMode = 0o700;
const sensitiveFileMode = 0o600;
const maximumCommandOutputBytes = 64 * 1024;
const wireGuardCommandTimeoutMilliseconds = 10_000;
const wireGuardTerminationGraceMilliseconds = 250;

const currentClientKeySchema = z.strictObject({
  version: z.literal(1),
  generation: z.string().regex(generationPattern),
});

const clientKeyBundleSchema = z.strictObject({
  version: z.literal(1),
  generation: z.string().regex(generationPattern),
  privateKey: z.string().regex(wireGuardKeyPattern),
  publicKey: z.string().regex(wireGuardKeyPattern),
});

type ClientKeyBundle = z.infer<typeof clientKeyBundleSchema>;

class DestinationExistsError extends Error {}

function invalid(field: string, message: string): never {
  throw new Error(`${field} ${message}`);
}

function isSafeValue(value: string): boolean {
  return value !== '' && !/[\r\n\t ]/.test(value);
}

function validateWireGuardKey(field: string, value: string): void {
  if (!wireGuardKeyPattern.test(value)) {
    invalid(field, 'must be a WireGuard key');
  }
}

function validateIpv4(field: string, value: string): void {
  const octets = value.split('.');
  if (
    !isSafeValue(value) ||
    octets.length !== 4 ||
    octets.some((octet) => !/^(0|[1-9]\d{0,2})$/.test(octet)) ||
    octets.some((octet) => Number(octet) > 255)
  ) {
    invalid(field, 'must be a canonical IPv4 address');
  }
}

function validateInteger(
  field: string,
  value: number,
  minimum: number,
  maximum: number,
): void {
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    invalid(field, `must be an integer from ${minimum} to ${maximum}`);
  }
}

function isErrno(error: unknown, code: string): boolean {
  return (
    error instanceof Error &&
    'code' in error &&
    (error as NodeJS.ErrnoException).code === code
  );
}

function statePaths(stateRoot: string) {
  const keysDirectory = join(stateRoot, 'client-keys');
  return {
    stateRoot,
    keysDirectory,
    pointer: join(stateRoot, 'current-client-key'),
    profile: join(stateRoot, 'wg0.conf'),
  };
}

async function lstatIfPresent(
  fileSystem: LocalWireGuardFileSystem,
  path: string,
): Promise<Stats | undefined> {
  try {
    return await fileSystem.lstat(path);
  } catch (error) {
    if (isErrno(error, 'ENOENT')) {
      return undefined;
    }
    throw error;
  }
}

async function ensureSecureDirectory(
  fileSystem: LocalWireGuardFileSystem,
  path: string,
  label: string,
): Promise<void> {
  let stats: Stats | undefined;
  try {
    stats = await lstatIfPresent(fileSystem, path);
    if (stats === undefined) {
      await fileSystem.mkdir(path, {
        recursive: true,
        mode: stateDirectoryMode,
      });
      stats = await fileSystem.lstat(path);
    }
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      throw new Error(`${label} must be a real directory`);
    }
    await fileSystem.chmod(path, stateDirectoryMode);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(label)) {
      throw error;
    }
    throw new Error(`Unable to secure ${label}`);
  }
}

async function prepareStateDirectories(
  fileSystem: LocalWireGuardFileSystem,
  stateRoot: string,
): Promise<ReturnType<typeof statePaths>> {
  const paths = statePaths(stateRoot);
  await ensureSecureDirectory(fileSystem, paths.stateRoot, 'state root');
  await ensureSecureDirectory(
    fileSystem,
    paths.keysDirectory,
    'client key directory',
  );
  return paths;
}

async function secureRegularFile(
  fileSystem: LocalWireGuardFileSystem,
  path: string,
  label: string,
  allowMissing: boolean,
): Promise<boolean> {
  let stats: Stats | undefined;
  try {
    stats = await lstatIfPresent(fileSystem, path);
  } catch {
    throw new Error(`Unable to inspect ${label}`);
  }
  if (stats === undefined) {
    if (allowMissing) {
      return false;
    }
    throw new Error(`${label} is missing`);
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new Error(`${label} must be a regular file`);
  }
  try {
    await fileSystem.chmod(path, sensitiveFileMode);
  } catch {
    throw new Error(`Unable to secure ${label}`);
  }
  return true;
}

function parseVersionedState<T>(
  text: string,
  label: string,
  schema: z.ZodType<T>,
): T {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(`${label} contains corrupt JSON`);
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} is malformed`);
  }
  const stateObject = value as Record<string, unknown>;
  if (!Object.hasOwn(stateObject, 'version') || stateObject['version'] !== 1) {
    throw new Error(`${label} has an unsupported state version`);
  }
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new Error(`${label} is malformed`);
  }
  return parsed.data;
}

async function readActivePair(
  fileSystem: LocalWireGuardFileSystem,
  paths: ReturnType<typeof statePaths>,
  runner: WireGuardCommandRunner,
): Promise<ClientKeyBundle | undefined> {
  if (
    !(await secureRegularFile(
      fileSystem,
      paths.pointer,
      'current-client-key pointer',
      true,
    ))
  ) {
    return undefined;
  }

  let pointerText: string;
  try {
    pointerText = await fileSystem.readFile(paths.pointer, 'utf8');
  } catch {
    throw new Error('Unable to read current-client-key pointer');
  }
  const pointer = parseVersionedState(
    pointerText,
    'current-client-key pointer',
    currentClientKeySchema,
  );
  const { generation } = pointer;
  const bundlePath = join(paths.keysDirectory, `${generation}.json`);
  await secureRegularFile(fileSystem, bundlePath, 'client key bundle', false);

  let bundleText: string;
  try {
    bundleText = await fileSystem.readFile(bundlePath, 'utf8');
  } catch {
    throw new Error('Unable to read client key bundle');
  }
  const bundle = parseVersionedState(
    bundleText,
    'client key bundle',
    clientKeyBundleSchema,
  );
  if (bundle.generation !== generation) {
    throw new Error('client key bundle is malformed');
  }
  const derivedPublicKey = await derivePublicKey(runner, bundle.privateKey);
  if (derivedPublicKey !== bundle.publicKey) {
    throw new Error('stored client key pair does not match');
  }
  return bundle;
}

async function syncDirectory(
  fileSystem: LocalWireGuardFileSystem,
  directory: string,
): Promise<void> {
  let handle: LocalWireGuardFileHandle | undefined;
  try {
    handle = await fileSystem.open(directory, 'r');
    await handle.sync();
  } catch (error) {
    if (!isErrno(error, 'EINVAL') && !isErrno(error, 'ENOTSUP')) {
      throw error;
    }
  } finally {
    await handle?.close();
  }
}

async function atomicWriteSensitiveFile(input: {
  fileSystem: LocalWireGuardFileSystem;
  destination: string;
  contents: string;
  label: string;
  rejectExisting?: boolean;
}): Promise<void> {
  // This lstat is defense in depth against static symlinks. A same-user process
  // could race it, but the enclosing state directory is mode 0700; creation
  // below additionally uses an atomic no-replace hard link.
  const destinationExists = await secureRegularFile(
    input.fileSystem,
    input.destination,
    input.label,
    true,
  );
  if (destinationExists && input.rejectExisting === true) {
    throw new DestinationExistsError(`${input.label} already exists`);
  }

  const tempPath = `${input.destination}.tmp-${process.pid}-${randomUUID()}`;
  let handle: LocalWireGuardFileHandle | undefined;
  let tempExists = false;
  let destinationPromoted = false;
  try {
    handle = await input.fileSystem.open(tempPath, 'wx', sensitiveFileMode);
    tempExists = true;
    await handle.writeFile(input.contents, { encoding: 'utf8' });
    await input.fileSystem.chmod(tempPath, sensitiveFileMode);
    await handle.sync();
    await handle.close();
    handle = undefined;
    if (input.rejectExisting === true) {
      await input.fileSystem.link(tempPath, input.destination);
      destinationPromoted = true;
      await input.fileSystem.unlink(tempPath);
      tempExists = false;
    } else {
      await input.fileSystem.rename(tempPath, input.destination);
      destinationPromoted = true;
      tempExists = false;
    }
    await syncDirectory(input.fileSystem, dirname(input.destination));
  } catch (error) {
    try {
      await handle?.close();
    } catch {
      // The primary write failure is more actionable than a close failure.
    }
    if (tempExists) {
      try {
        await input.fileSystem.unlink(tempPath);
      } catch {
        // Cleanup is best effort and only ever targets this operation's temp file.
      }
    }
    if (destinationPromoted) {
      const operation = input.rejectExisting === true ? 'created' : 'replaced';
      throw new Error(
        `${input.label} was ${operation}, but directory durability is uncertain`,
      );
    }
    if (input.rejectExisting === true && isErrno(error, 'EEXIST')) {
      throw new DestinationExistsError(`${input.label} already exists`);
    }
    throw new Error(`Unable to atomically write ${input.label}`);
  }
}

async function removeOwnedUnreferencedBundle(
  fileSystem: LocalWireGuardFileSystem,
  bundlePath: string,
  ownedStats: Stats,
): Promise<void> {
  try {
    const currentStats = await fileSystem.lstat(bundlePath);
    if (
      currentStats.isSymbolicLink() ||
      !currentStats.isFile() ||
      currentStats.dev !== ownedStats.dev ||
      currentStats.ino !== ownedStats.ino
    ) {
      return;
    }
    await fileSystem.unlink(bundlePath);
    await syncDirectory(fileSystem, dirname(bundlePath));
  } catch {
    // An orphan is harmless and must not hide the successfully published winner.
  }
}

function terminalNewlineTrimmed(value: string): string {
  if (value.endsWith('\r\n')) {
    return value.slice(0, -2);
  }
  return value.endsWith('\n') ? value.slice(0, -1) : value;
}

async function generateKeyPair(
  runner: WireGuardCommandRunner,
): Promise<{ privateKey: string; publicKey: string }> {
  let privateResult: WireGuardCommandResult;
  try {
    privateResult = await runner.run({ command: 'wg', args: ['genkey'] });
  } catch (error) {
    if (isErrno(error, 'ENOENT')) {
      throw new Error('wg executable was not found; install wireguard-tools');
    }
    throw new Error('Unable to execute wg genkey');
  }
  if (privateResult.exitCode !== 0) {
    throw new Error('wg genkey failed with a non-zero exit code');
  }
  const privateKey = terminalNewlineTrimmed(privateResult.stdout);
  if (!wireGuardKeyPattern.test(privateKey)) {
    throw new Error('wg genkey returned a malformed key');
  }

  return { privateKey, publicKey: await derivePublicKey(runner, privateKey) };
}

async function derivePublicKey(
  runner: WireGuardCommandRunner,
  privateKey: string,
): Promise<string> {
  let publicResult: WireGuardCommandResult;
  try {
    publicResult = await runner.run({
      command: 'wg',
      args: ['pubkey'],
      stdin: privateKey,
    });
  } catch (error) {
    if (isErrno(error, 'ENOENT')) {
      throw new Error('wg executable was not found; install wireguard-tools');
    }
    throw new Error('Unable to execute wg pubkey');
  }
  if (publicResult.exitCode !== 0) {
    throw new Error('wg pubkey failed with a non-zero exit code');
  }
  const publicKey = terminalNewlineTrimmed(publicResult.stdout);
  if (!wireGuardKeyPattern.test(publicKey)) {
    throw new Error('wg pubkey returned a malformed key');
  }
  return publicKey;
}

export function createWireGuardCommandRunner(
  outputLimitBytes = maximumCommandOutputBytes,
  timeoutMilliseconds = wireGuardCommandTimeoutMilliseconds,
  terminationGraceMilliseconds = wireGuardTerminationGraceMilliseconds,
): WireGuardCommandRunner {
  if (!Number.isSafeInteger(outputLimitBytes) || outputLimitBytes < 1) {
    throw new Error('wg command output limit must be a positive integer');
  }
  if (!Number.isSafeInteger(timeoutMilliseconds) || timeoutMilliseconds < 1) {
    throw new Error('wg command timeout must be a positive integer');
  }
  if (
    !Number.isSafeInteger(terminationGraceMilliseconds) ||
    terminationGraceMilliseconds < 1
  ) {
    throw new Error('wg termination grace must be a positive integer');
  }
  return {
    run: (input) =>
      new Promise((resolveCommand, rejectCommand) => {
        const child = spawn(input.command, [...input.args], {
          shell: false,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        let outputBytes = 0;
        let settled = false;
        let failure: Error | undefined;
        let forceKillTimeout: NodeJS.Timeout | undefined;

        const terminate = (error: Error): void => {
          if (failure === undefined && !settled) {
            failure = error;
            clearTimeout(timeout);
            child.kill('SIGTERM');
            forceKillTimeout = setTimeout(() => {
              child.kill('SIGKILL');
            }, terminationGraceMilliseconds);
          }
        };
        const collect = (stream: 'stdout' | 'stderr', chunk: Buffer): void => {
          if (failure !== undefined) {
            return;
          }
          outputBytes += chunk.byteLength;
          if (outputBytes > outputLimitBytes) {
            terminate(new Error('wg command exceeded its output limit'));
            return;
          }
          if (stream === 'stdout') {
            stdout += chunk.toString('utf8');
          } else {
            stderr += chunk.toString('utf8');
          }
        };
        const timeout = setTimeout(() => {
          terminate(
            new Error(`wg command timed out after ${timeoutMilliseconds}ms`),
          );
        }, timeoutMilliseconds);

        child.stdout.on('data', (chunk: Buffer) => collect('stdout', chunk));
        child.stderr.on('data', (chunk: Buffer) => collect('stderr', chunk));
        child.once('error', (error) => {
          if (failure === undefined) {
            failure = error;
            clearTimeout(timeout);
          }
        });
        child.once('close', (exitCode) => {
          if (!settled) {
            settled = true;
            clearTimeout(timeout);
            if (forceKillTimeout !== undefined) {
              clearTimeout(forceKillTimeout);
            }
            if (failure !== undefined) {
              rejectCommand(failure);
            } else {
              resolveCommand({ stdout, stderr, exitCode: exitCode ?? 1 });
            }
          }
        });
        child.stdin.on('error', () => {
          terminate(new Error('Unable to provide stdin to wg command'));
        });
        child.stdin.end(input.stdin ?? '');
      }),
  };
}

export async function ensureClientKeyPair(
  options: EnsureClientKeyPairOptions = {},
): Promise<EnsureClientKeyPairResult> {
  const fileSystem = options.fileSystem ?? nodeLocalWireGuardFileSystem;
  const root = options.stateRoot ?? resolve('.state');
  const paths = await prepareStateDirectories(fileSystem, root);
  const runner = options.runner ?? createWireGuardCommandRunner();
  const activePair = await readActivePair(fileSystem, paths, runner);
  if (activePair !== undefined) {
    return {
      publicKey: activePair.publicKey,
      generation: activePair.generation,
      created: false,
    };
  }

  const generation = (options.generationId ?? randomUUID)();
  if (!generationPattern.test(generation)) {
    throw new Error('generation id contains an invalid generation');
  }
  const bundlePath = join(paths.keysDirectory, `${generation}.json`);
  if (
    await secureRegularFile(
      fileSystem,
      bundlePath,
      'client key generation bundle',
      true,
    )
  ) {
    throw new Error('client key generation bundle already exists');
  }

  const pair = await generateKeyPair(runner);
  const bundle: ClientKeyBundle = { version: 1, generation, ...pair };
  await atomicWriteSensitiveFile({
    fileSystem,
    destination: bundlePath,
    contents: `${JSON.stringify(bundle)}\n`,
    label: 'client key generation bundle',
    rejectExisting: true,
  });
  const ownedBundleStats = await fileSystem.lstat(bundlePath);
  try {
    await atomicWriteSensitiveFile({
      fileSystem,
      destination: paths.pointer,
      contents: `${JSON.stringify({ version: 1, generation })}\n`,
      label: 'current-client-key pointer',
      rejectExisting: true,
    });
  } catch (error) {
    if (!(error instanceof DestinationExistsError)) {
      throw error;
    }
    const winningPair = await readActivePair(fileSystem, paths, runner);
    if (winningPair === undefined) {
      throw new Error(
        'current-client-key pointer disappeared during publication',
      );
    }
    if (winningPair.generation !== generation) {
      await removeOwnedUnreferencedBundle(
        fileSystem,
        bundlePath,
        ownedBundleStats,
      );
    }
    return {
      publicKey: winningPair.publicKey,
      generation: winningPair.generation,
      created: false,
    };
  }

  return { publicKey: pair.publicKey, generation, created: true };
}

export async function stageClientKeyPair(
  options: StageClientKeyPairOptions = {},
): Promise<StageClientKeyPairResult> {
  const fileSystem = options.fileSystem ?? nodeLocalWireGuardFileSystem;
  const root = options.stateRoot ?? resolve('.state');
  const paths = await prepareStateDirectories(fileSystem, root);
  const runner = options.runner ?? createWireGuardCommandRunner();
  const generation = (options.generationId ?? randomUUID)();
  if (!generationPattern.test(generation)) {
    throw new Error('generation id contains an invalid generation');
  }
  const bundlePath = join(paths.keysDirectory, `${generation}.json`);
  if (
    await secureRegularFile(
      fileSystem,
      bundlePath,
      'staged client key bundle',
      true,
    )
  ) {
    throw new Error('staged client key bundle already exists');
  }

  const pair = await generateKeyPair(runner);
  const bundle: ClientKeyBundle = { version: 1, generation, ...pair };
  await atomicWriteSensitiveFile({
    fileSystem,
    destination: bundlePath,
    contents: `${JSON.stringify(bundle)}\n`,
    label: 'staged client key bundle',
    rejectExisting: true,
  });
  return { publicKey: pair.publicKey, generation };
}

export async function promoteClientKeyPair(
  options: PromoteClientKeyPairOptions,
): Promise<PromoteClientKeyPairResult> {
  const fileSystem = options.fileSystem ?? nodeLocalWireGuardFileSystem;
  const root = options.stateRoot ?? resolve('.state');
  const paths = await prepareStateDirectories(fileSystem, root);
  const runner = options.runner ?? createWireGuardCommandRunner();
  if (!generationPattern.test(options.generation)) {
    throw new Error('generation id contains an invalid generation');
  }
  const bundlePath = join(paths.keysDirectory, `${options.generation}.json`);
  await secureRegularFile(fileSystem, bundlePath, 'client key bundle', false);
  const bundleText = await fileSystem.readFile(bundlePath, 'utf8');
  const bundle = parseVersionedState(
    bundleText,
    'client key bundle',
    clientKeyBundleSchema,
  );
  if (bundle.generation !== options.generation) {
    throw new Error('client key bundle is malformed');
  }
  const derivedPublicKey = await derivePublicKey(runner, bundle.privateKey);
  if (derivedPublicKey !== bundle.publicKey) {
    throw new Error('stored client key pair does not match');
  }
  await atomicWriteSensitiveFile({
    fileSystem,
    destination: paths.pointer,
    contents: `${JSON.stringify({
      version: 1,
      generation: options.generation,
    })}\n`,
    label: 'current-client-key pointer',
  });
  return { publicKey: bundle.publicKey, generation: bundle.generation };
}

export async function writeProfile(
  input: WriteProfileInput,
): Promise<{ path: string }> {
  const fileSystem = input.fileSystem ?? nodeLocalWireGuardFileSystem;
  const root = input.stateRoot ?? resolve('.state');
  const paths = await prepareStateDirectories(fileSystem, root);
  const activePair = await readActivePair(
    fileSystem,
    paths,
    input.runner ?? createWireGuardCommandRunner(),
  );
  if (activePair === undefined) {
    throw new Error(
      'No active client key pair; generate one before writing a profile',
    );
  }
  const profile = renderMacosWgQuickProfile({
    config: input.config,
    clientPrivateKey: activePair.privateKey,
    serverPublicKey: input.serverPublicKey,
    endpointIpv4: input.endpointIpv4,
  });
  await atomicWriteSensitiveFile({
    fileSystem,
    destination: paths.profile,
    contents: profile,
    label: 'WireGuard profile wg0.conf',
  });
  return { path: paths.profile };
}

export function redactWireGuardText(value: string): string {
  return value
    .replace(/^(\s*PrivateKey\s*=\s*).*$/gim, '$1[REDACTED]')
    .replace(/[A-Za-z0-9+/]{43}=/g, '[REDACTED]');
}
