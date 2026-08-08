import { spawn } from 'node:child_process';
import { lstat, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join } from 'node:path';

import type {
  ProfileInspection,
  TunnelInspection,
} from './runtime-workflows.js';

export interface LocalCommandInput {
  command: string;
  args: readonly string[];
  env?: NodeJS.ProcessEnv;
  interactive?: boolean;
  inheritOutput?: boolean;
  timeoutMs?: number;
}

export interface LocalCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface LocalCommandRunner {
  run(input: LocalCommandInput): Promise<LocalCommandResult>;
}

export interface LocalPathMetadata {
  kind: 'file' | 'socket';
  mtimeMs: number;
  mode?: number;
}

export interface LocalPathInspector {
  inspect(path: string): Promise<LocalPathMetadata | undefined>;
}

const maximumOutputBytes = 64 * 1024;
const terminationGraceMilliseconds = 250;
const cdkTimeoutMilliseconds = 30 * 60 * 1_000;
const wireGuardKeyPattern = /^[A-Za-z0-9+/]{43}=$/;
const logicalInterfacePattern = /^[A-Za-z0-9_=+.-]{1,15}$/;
const realInterfacePattern = /^[A-Za-z0-9_=+.-]{1,32}$/;
const privilegedExecutableNames = new Set(['wg', 'wg-quick']);
const trustedPrivilegedExecutableDirectories = new Set([
  '/opt/homebrew/bin',
  '/usr/local/bin',
  '/opt/local/bin',
  '/usr/bin',
  '/bin',
]);
const privilegedWireGuardPath = Array.from(
  trustedPrivilegedExecutableDirectories,
).join(':');

function isErrno(error: unknown, code: string): boolean {
  return (
    error instanceof Error &&
    'code' in error &&
    (error as NodeJS.ErrnoException).code === code
  );
}

export function createLocalCommandRunner(): LocalCommandRunner {
  return {
    run: (input) =>
      new Promise((resolveCommand, rejectCommand) => {
        const child = spawn(input.command, [...input.args], {
          shell: false,
          env:
            input.env === undefined
              ? process.env
              : { ...process.env, ...input.env },
          stdio: input.inheritOutput
            ? ['inherit', 'inherit', 'inherit']
            : input.interactive
              ? ['inherit', 'pipe', 'pipe']
              : ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        let outputBytes = 0;
        let failure: Error | undefined;
        let settled = false;
        let forceKillTimer: ReturnType<typeof setTimeout> | undefined;

        const requestTermination = (error: Error): void => {
          if (failure !== undefined || settled) {
            return;
          }
          failure = error;
          child.kill('SIGTERM');
          forceKillTimer = setTimeout(() => {
            child.kill('SIGKILL');
          }, terminationGraceMilliseconds);
        };
        const collect = (stream: 'stdout' | 'stderr', chunk: Buffer): void => {
          if (failure !== undefined) {
            return;
          }
          outputBytes += chunk.byteLength;
          if (outputBytes > maximumOutputBytes) {
            requestTermination(
              new Error(`Command ${input.command} exceeded its output limit`),
            );
            return;
          }
          if (stream === 'stdout') {
            stdout += chunk.toString('utf8');
          } else {
            stderr += chunk.toString('utf8');
          }
        };

        const timeout =
          input.timeoutMs === undefined
            ? undefined
            : setTimeout(() => {
                requestTermination(
                  new Error(
                    `Command ${input.command} timed out after ${input.timeoutMs}ms`,
                  ),
                );
              }, input.timeoutMs);

        child.stdout?.on('data', (chunk: Buffer) => collect('stdout', chunk));
        child.stderr?.on('data', (chunk: Buffer) => collect('stderr', chunk));
        child.once('error', (error) => requestTermination(error));
        child.once('close', (exitCode) => {
          if (settled) {
            return;
          }
          settled = true;
          if (timeout !== undefined) {
            clearTimeout(timeout);
          }
          if (forceKillTimer !== undefined) {
            clearTimeout(forceKillTimer);
          }
          if (failure !== undefined) {
            rejectCommand(failure);
          } else {
            resolveCommand({ stdout, stderr, exitCode: exitCode ?? 1 });
          }
        });
      }),
  };
}

function createLocalPathInspector(): LocalPathInspector {
  return {
    inspect: async (path) => {
      try {
        const stats = await lstat(path);
        if (stats.isSymbolicLink()) {
          throw new Error(`${path} must not be a symbolic link`);
        }
        if (stats.isFile()) {
          return { kind: 'file', mtimeMs: stats.mtimeMs, mode: stats.mode };
        }
        if (stats.isSocket()) {
          return { kind: 'socket', mtimeMs: stats.mtimeMs };
        }
        throw new Error(`${path} has an unexpected file type`);
      } catch (error) {
        if (isErrno(error, 'ENOENT')) {
          return undefined;
        }
        throw error;
      }
    },
  };
}

export interface MacLocalSystemAdapterOptions {
  runner?: LocalCommandRunner;
  pathInspector?: LocalPathInspector;
  executablePaths?: Partial<Record<'pnpm' | 'wg' | 'wg-quick', string>>;
  platform?: NodeJS.Platform;
}

export class MacLocalSystemAdapter {
  private readonly runner: LocalCommandRunner;
  private readonly pathInspector: LocalPathInspector;
  private readonly executablePaths = new Map<string, string>();
  private readonly platform: NodeJS.Platform;

  public constructor(options: MacLocalSystemAdapterOptions = {}) {
    this.runner = options.runner ?? createLocalCommandRunner();
    this.pathInspector = options.pathInspector ?? createLocalPathInspector();
    this.platform = options.platform ?? process.platform;
    for (const [name, path] of Object.entries(options.executablePaths ?? {})) {
      if (path !== undefined) {
        this.executablePaths.set(name, this.validateExecutablePath(name, path));
      }
    }
  }

  public async checkPrerequisites(commands: readonly string[]): Promise<void> {
    this.ensureDarwin();
    for (const command of commands) {
      if (!/^[A-Za-z0-9._+-]+$/.test(command)) {
        throw new Error('Prerequisite command name is invalid');
      }
      const result = await this.runner.run({
        command: '/usr/bin/which',
        args: [command],
        timeoutMs: 5_000,
      });
      if (result.exitCode !== 0) {
        throw new Error(`Required executable ${command} was not found on PATH`);
      }
      this.executablePaths.set(
        command,
        this.validateExecutablePath(command, result.stdout),
      );
    }
  }

  public async runCdk(input: {
    args: readonly string[];
    env: NodeJS.ProcessEnv;
  }): Promise<void> {
    this.ensureDarwin();
    const outputDirectory = await mkdtemp(
      join(tmpdir(), 'personal-aws-vpn-cdk-'),
    );
    try {
      const result = await this.runner.run({
        command: await this.resolveExecutable('pnpm'),
        args: ['exec', 'cdk', '--output', outputDirectory, ...input.args],
        env: input.env,
        interactive: true,
        inheritOutput: true,
        timeoutMs: cdkTimeoutMilliseconds,
      });
      if (result.exitCode !== 0) {
        throw new Error('AWS CDK command failed');
      }
    } finally {
      await rm(outputDirectory, { force: true, recursive: true });
    }
  }

  public async connect(profilePath: string): Promise<void> {
    this.ensureDarwin();
    const profile = await this.inspectProfile(profilePath);
    if (!profile.exists || profile.mode !== 0o600) {
      throw new Error('WireGuard profile must exist with 0600 permissions');
    }
    if ((await this.inspectTunnel(profilePath)).connected) {
      return;
    }
    await this.ensureSudo();
    const result = await this.runner.run({
      command: '/usr/bin/sudo',
      args: [
        '-n',
        '--',
        '/usr/bin/env',
        `PATH=${privilegedWireGuardPath}`,
        await this.resolveExecutable('wg-quick'),
        'up',
        profilePath,
      ],
      interactive: true,
      inheritOutput: true,
      timeoutMs: 60_000,
    });
    if (result.exitCode !== 0) {
      throw new Error('Unable to connect the WireGuard profile');
    }
  }

  public async disconnect(profilePath: string): Promise<void> {
    this.ensureDarwin();
    if (!(await this.inspectTunnel(profilePath)).connected) {
      return;
    }
    await this.ensureSudo();
    const result = await this.runner.run({
      command: '/usr/bin/sudo',
      args: [
        '-n',
        '--',
        '/usr/bin/env',
        `PATH=${privilegedWireGuardPath}`,
        await this.resolveExecutable('wg-quick'),
        'down',
        profilePath,
      ],
      interactive: true,
      inheritOutput: true,
      timeoutMs: 60_000,
    });
    if (result.exitCode !== 0) {
      throw new Error('Unable to disconnect the WireGuard profile');
    }
  }

  public async inspectTunnel(profilePath: string): Promise<TunnelInspection> {
    this.ensureDarwin();
    const logicalName = this.logicalInterfaceName(profilePath);
    const mappingPath = `/var/run/wireguard/${logicalName}.name`;
    await this.ensureSudo();
    const mappingMetadata = await this.inspectPrivilegedRunPath(mappingPath);
    if (mappingMetadata === undefined) {
      return { connected: false };
    }
    if (mappingMetadata.kind !== 'file') {
      throw new Error('WireGuard interface mapping is not a regular file');
    }
    const mapping = await this.runner.run({
      command: '/usr/bin/sudo',
      args: ['-n', '--', '/bin/cat', mappingPath],
      timeoutMs: 5_000,
    });
    if (mapping.exitCode !== 0) {
      throw new Error('Unable to read WireGuard interface mapping');
    }
    const realInterface = mapping.stdout.trim();
    if (!realInterfacePattern.test(realInterface)) {
      throw new Error('WireGuard interface mapping is malformed');
    }
    const socketPath = `/var/run/wireguard/${realInterface}.sock`;
    const socketMetadata = await this.inspectPrivilegedRunPath(socketPath);
    if (socketMetadata === undefined) {
      return { connected: false };
    }
    if (socketMetadata.kind !== 'socket') {
      throw new Error('WireGuard control socket is not a socket');
    }
    if (Math.abs(socketMetadata.mtimeMs - mappingMetadata.mtimeMs) >= 2_000) {
      return { connected: false };
    }
    const inspection = await this.runner.run({
      command: '/usr/bin/sudo',
      args: [
        '-n',
        '--',
        await this.resolveExecutable('wg'),
        'show',
        realInterface,
        'latest-handshakes',
      ],
      timeoutMs: 5_000,
    });
    if (inspection.exitCode !== 0) {
      throw new Error('Unable to inspect WireGuard tunnel handshakes');
    }
    const lines = inspection.stdout
      .trim()
      .split(/\r?\n/)
      .filter((line) => line !== '');
    if (lines.length === 0) {
      return { connected: true };
    }
    if (lines.length !== 1) {
      throw new Error('WireGuard tunnel has more than one peer');
    }
    const [publicKey, timestamp, ...extra] = lines[0]!.split(/\s+/);
    if (
      publicKey === undefined ||
      timestamp === undefined ||
      extra.length > 0 ||
      !wireGuardKeyPattern.test(publicKey) ||
      !/^\d+$/.test(timestamp)
    ) {
      throw new Error('WireGuard handshake output is malformed');
    }
    const latestHandshakeEpochSeconds = Number(timestamp);
    if (!Number.isSafeInteger(latestHandshakeEpochSeconds)) {
      throw new Error('WireGuard handshake timestamp is malformed');
    }
    return {
      connected: true,
      ...(latestHandshakeEpochSeconds === 0
        ? {}
        : { latestHandshakeEpochSeconds }),
    };
  }

  public async resolveDns(hostname: string): Promise<boolean> {
    this.ensureDarwin();
    this.validateHostname(hostname);
    const result = await this.runner.run({
      command: '/usr/bin/dscacheutil',
      args: ['-q', 'host', '-a', 'name', hostname],
      timeoutMs: 10_000,
    });
    return result.exitCode === 0 && result.stdout.trim() !== '';
  }

  public async fetchIpv4(url: string): Promise<string> {
    this.ensureDarwin();
    this.validateHttpsUrl(url);
    const result = await this.runner.run({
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
        url,
      ],
      timeoutMs: 12_000,
    });
    if (result.exitCode !== 0) {
      throw new Error('IPv4 egress probe failed');
    }
    return result.stdout.trim();
  }

  public async canReachIpv6(url: string): Promise<boolean> {
    this.ensureDarwin();
    this.validateHttpsUrl(url);
    const result = await this.runner.run({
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
        url,
      ],
      timeoutMs: 12_000,
    });
    return result.exitCode === 0;
  }

  public async inspectProfile(profilePath: string): Promise<ProfileInspection> {
    this.ensureDarwin();
    this.logicalInterfaceName(profilePath);
    const metadata = await this.pathInspector.inspect(profilePath);
    if (metadata === undefined) {
      return { exists: false };
    }
    if (metadata.kind !== 'file') {
      throw new Error('WireGuard profile must be a regular file');
    }
    return {
      exists: true,
      ...(metadata.mode === undefined ? {} : { mode: metadata.mode & 0o777 }),
    };
  }

  private async ensureSudo(): Promise<void> {
    const result = await this.runner.run({
      command: '/usr/bin/sudo',
      args: ['-v'],
      interactive: true,
      inheritOutput: true,
      timeoutMs: 60_000,
    });
    if (result.exitCode !== 0) {
      throw new Error('Unable to validate sudo privileges');
    }
  }

  private async inspectPrivilegedRunPath(
    path: string,
  ): Promise<LocalPathMetadata | undefined> {
    const result = await this.runner.run({
      command: '/usr/bin/sudo',
      args: ['-n', '--', '/usr/bin/stat', '-f', '%HT\t%m', path],
      timeoutMs: 5_000,
    });
    if (result.exitCode !== 0) {
      return undefined;
    }
    const [rawKind, rawMtime, ...extra] = result.stdout.trim().split(/\t/);
    if (
      rawKind === undefined ||
      rawMtime === undefined ||
      extra.length > 0 ||
      !/^\d+$/.test(rawMtime)
    ) {
      throw new Error('Privileged WireGuard path metadata is malformed');
    }
    const mtimeSeconds = Number(rawMtime);
    if (!Number.isSafeInteger(mtimeSeconds)) {
      throw new Error('Privileged WireGuard path metadata is malformed');
    }
    const normalizedKind = rawKind.toLowerCase();
    if (normalizedKind.includes('regular')) {
      return { kind: 'file', mtimeMs: mtimeSeconds * 1_000 };
    }
    if (normalizedKind.includes('socket')) {
      return { kind: 'socket', mtimeMs: mtimeSeconds * 1_000 };
    }
    if (normalizedKind.includes('symbolic')) {
      throw new Error('Privileged WireGuard path must not be a symbolic link');
    }
    throw new Error('Privileged WireGuard path has an unexpected file type');
  }

  private ensureDarwin(): void {
    if (this.platform !== 'darwin') {
      throw new Error('Personal AWS VPN lifecycle commands require macOS');
    }
  }

  private async resolveExecutable(command: string): Promise<string> {
    const cached = this.executablePaths.get(command);
    if (cached !== undefined) {
      return cached;
    }
    await this.checkPrerequisites([command]);
    return this.executablePaths.get(command)!;
  }

  private validateExecutablePath(command: string, value: string): string {
    const path = value.trim();
    if (
      !/^[A-Za-z0-9._+-]+$/.test(command) ||
      !isAbsolute(path) ||
      path.split(/\r?\n/).length !== 1
    ) {
      throw new Error(`Resolved executable path for ${command} is invalid`);
    }
    if (
      privilegedExecutableNames.has(command) &&
      !trustedPrivilegedExecutableDirectories.has(dirname(path))
    ) {
      throw new Error(
        `Resolved executable path for ${command} is outside trusted macOS tool directories`,
      );
    }
    return path;
  }

  private logicalInterfaceName(profilePath: string): string {
    const filename = basename(profilePath);
    const logicalName = filename.endsWith('.conf')
      ? filename.slice(0, -'.conf'.length)
      : '';
    if (
      !isAbsolute(profilePath) ||
      !logicalInterfacePattern.test(logicalName)
    ) {
      throw new Error(
        'WireGuard profile filename must be an absolute safe interface name ending in .conf',
      );
    }
    return logicalName;
  }

  private validateHostname(hostname: string): void {
    if (
      hostname.length < 1 ||
      hostname.length > 253 ||
      !hostname
        .split('.')
        .every(
          (label) =>
            label.length >= 1 &&
            label.length <= 63 &&
            /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label),
        )
    ) {
      throw new Error('DNS probe hostname is invalid');
    }
  }

  private validateHttpsUrl(value: string): void {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error('Probe must use a safe HTTPS URL');
    }
    if (
      /[\r\n\t ]/.test(value) ||
      url.protocol !== 'https:' ||
      url.hostname === '' ||
      url.username !== '' ||
      url.password !== '' ||
      url.hash !== ''
    ) {
      throw new Error('Probe must use a safe HTTPS URL');
    }
  }
}
