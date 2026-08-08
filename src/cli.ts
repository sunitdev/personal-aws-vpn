import { CloudFormationClient } from '@aws-sdk/client-cloudformation';
import { EC2Client } from '@aws-sdk/client-ec2';
import { SSMClient } from '@aws-sdk/client-ssm';
import { STSClient } from '@aws-sdk/client-sts';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import type { Readable, Writable } from 'node:stream';

import {
  AwsCloudFormationAdapter,
  AwsEc2Adapter,
  AwsSsmAdapter,
  AwsStsAdapter,
} from './aws-lifecycle.js';
import { loadVpnConfig } from './config.js';
import {
  ensureClientKeyPair,
  promoteClientKeyPair,
  stageClientKeyPair,
  writeProfile,
} from './local-wireguard.js';
import { MacLocalSystemAdapter } from './local-system.js';
import {
  profileVpn,
  resetKeysVpn,
  setupVpn,
  startVpn,
  stopVpn,
  teardownVpn,
} from './setup-workflows.js';
import {
  connectVpn,
  disconnectVpn,
  downVpn,
  statusVpn,
  verifyVpn,
} from './runtime-workflows.js';

export const lifecycleCommands = [
  'setup',
  'up',
  'status',
  'down',
  'teardown',
  'start',
  'profile',
  'connect',
  'verify',
  'disconnect',
  'stop',
  'reset-keys',
] as const;

export type LifecycleCommand = (typeof lifecycleCommands)[number];

export interface LifecycleOperations {
  setup(): Promise<unknown>;
  up(): Promise<unknown>;
  status(): Promise<unknown>;
  down(): Promise<unknown>;
  teardown(confirmation: string): Promise<unknown>;
  start(): Promise<unknown>;
  profile(): Promise<unknown>;
  connect(): Promise<unknown>;
  verify(): Promise<unknown>;
  disconnect(): Promise<unknown>;
  stop(): Promise<unknown>;
  resetKeys(): Promise<unknown>;
}

export interface LifecycleCliInput {
  argv: readonly string[];
  env?: NodeJS.ProcessEnv;
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  operations?: LifecycleOperations;
}

interface ParsedArgs {
  command: LifecycleCommand;
  confirmation?: string;
}

const commandSet = new Set<string>(lifecycleCommands);
const profilePath = resolve('.state', 'wg0.conf');

function isLifecycleCommand(value: string): value is LifecycleCommand {
  return commandSet.has(value);
}

function writeLine(stream: Writable, value: string): void {
  stream.write(`${value}\n`);
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const [command, ...rest] = argv;
  if (command === undefined || !isLifecycleCommand(command)) {
    throw new Error(
      `Usage: node --import tsx src/cli.ts <${lifecycleCommands.join('|')}>`,
    );
  }

  let confirmation: string | undefined;
  for (let index = 0; index < rest.length; index += 1) {
    const arg = rest[index];
    if (arg === '--confirm') {
      const value = rest[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new Error('--confirm requires a value');
      }
      confirmation = value;
      index += 1;
    } else {
      throw new Error(`Unknown argument ${arg}`);
    }
  }

  if (confirmation !== undefined && command !== 'teardown') {
    throw new Error('--confirm is only valid with teardown');
  }
  return { command, ...(confirmation === undefined ? {} : { confirmation }) };
}

async function promptForConfirmation(input: {
  stackName: string;
  stdin: Readable;
  stdout: Writable;
}): Promise<string> {
  const readline = createInterface({
    input: input.stdin,
    output: input.stdout,
  });
  try {
    const answer = await readline.question(
      `Type ${input.stackName} to destroy the VPN stack: `,
    );
    return answer.trim();
  } finally {
    readline.close();
  }
}

function publicResult(value: unknown): unknown {
  return value === undefined ? { ok: true } : value;
}

function formatStatus(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function createLifecycleOperations(
  env: NodeJS.ProcessEnv = process.env,
  streams: Pick<LifecycleCliInput, 'stderr'> = {},
): { operations: LifecycleOperations; stackName: string } {
  const config = loadVpnConfig({ env });
  const clientOptions = { region: config.awsRegion };
  const cloudFormation = new AwsCloudFormationAdapter(
    new CloudFormationClient(clientOptions),
  );
  const ec2 = new AwsEc2Adapter(new EC2Client(clientOptions));
  const ssm = new AwsSsmAdapter(new SSMClient(clientOptions));
  const sts = new AwsStsAdapter(new STSClient(clientOptions));
  const local = new MacLocalSystemAdapter();
  const stderr = streams.stderr ?? process.stderr;
  const warn = (message: string): void =>
    writeLine(stderr, `Warning: ${message}`);
  const reportTarget = (target: {
    accountId: string;
    arn: string;
    region: string;
    stackName: string;
  }): void => {
    writeLine(stderr, `AWS account: ${target.accountId}`);
    writeLine(stderr, `AWS caller: ${target.arn}`);
    writeLine(stderr, `AWS region: ${target.region}`);
    writeLine(stderr, `Stack name: ${target.stackName}`);
  };

  const setupDependencies = {
    checkPrerequisites: local.checkPrerequisites.bind(local),
    getCallerIdentity: sts.getCallerIdentity.bind(sts),
    isInstanceTypeOffered: ec2.isInstanceTypeOffered.bind(ec2),
    reportTarget,
    ensureClientKeyPair,
    runCdk: local.runCdk.bind(local),
    getStackOutputs: cloudFormation.getStackOutputs.bind(cloudFormation),
    describeInstance: ec2.describeInstance.bind(ec2),
    startAndWait: ec2.startAndWait.bind(ec2),
    stopAndWait: ec2.stopAndWait.bind(ec2),
    waitUntilReady: ssm.waitUntilReady.bind(ssm),
    waitUntilServerReady: ssm.waitUntilServerReady.bind(ssm),
    bootstrapServer: ssm.bootstrapServer.bind(ssm),
    synchronizePeer: ssm.synchronizePeer.bind(ssm),
    getServerPublicKey: ssm.getServerPublicKey.bind(ssm),
    writeProfile,
    warn,
  };
  const runtimeDependencies = {
    profilePath,
    connect: local.connect.bind(local),
    disconnect: local.disconnect.bind(local),
    inspectTunnel: () => local.inspectTunnel(profilePath),
    resolveDns: local.resolveDns.bind(local),
    fetchIpv4: local.fetchIpv4.bind(local),
    canReachIpv6: local.canReachIpv6.bind(local),
    nowEpochSeconds: () => Math.floor(Date.now() / 1_000),
    getStackOutputs: cloudFormation.getStackOutputs.bind(cloudFormation),
    describeInstance: ec2.describeInstance.bind(ec2),
    stopAndWait: ec2.stopAndWait.bind(ec2),
    isSsmOnline: ssm.isOnline.bind(ssm),
    inspectProfile: local.inspectProfile.bind(local),
    warn,
  };

  const operations: LifecycleOperations = {
    setup: () => setupVpn(config, setupDependencies),
    async up() {
      await startVpn(config, setupDependencies);
      await profileVpn(config, setupDependencies);
      await connectVpn(runtimeDependencies);
      return verifyVpn(config, runtimeDependencies);
    },
    status: () => statusVpn(config, runtimeDependencies),
    down: () => downVpn(config, runtimeDependencies),
    teardown: (confirmation) =>
      teardownVpn(
        config,
        {
          profilePath,
          disconnect: local.disconnect.bind(local),
          getStackOutputs: cloudFormation.getStackOutputs.bind(cloudFormation),
          stopAndWait: ec2.stopAndWait.bind(ec2),
          runCdk: local.runCdk.bind(local),
          warn,
        },
        { confirmation },
      ),
    start: () => startVpn(config, setupDependencies),
    profile: () => profileVpn(config, setupDependencies),
    connect: () => connectVpn(runtimeDependencies),
    verify: () => verifyVpn(config, runtimeDependencies),
    disconnect: () => disconnectVpn(runtimeDependencies),
    stop: () => stopVpn(config, setupDependencies),
    resetKeys: () =>
      resetKeysVpn(config, {
        ensureClientKeyPair,
        stageClientKeyPair,
        promoteClientKeyPair: (generation) =>
          promoteClientKeyPair({ generation }),
        getStackOutputs: cloudFormation.getStackOutputs.bind(cloudFormation),
        startAndWait: ec2.startAndWait.bind(ec2),
        waitUntilReady: ssm.waitUntilReady.bind(ssm),
        waitUntilServerReady: ssm.waitUntilServerReady.bind(ssm),
        synchronizePeer: ssm.synchronizePeer.bind(ssm),
        getServerPublicKey: ssm.getServerPublicKey.bind(ssm),
        writeProfile,
        warn,
      }),
  };
  return { operations, stackName: config.stackName };
}

export async function runLifecycleCli(
  input: LifecycleCliInput,
): Promise<number> {
  const stdout = input.stdout ?? process.stdout;
  const stderr = input.stderr ?? process.stderr;
  const stdin = input.stdin ?? process.stdin;

  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(input.argv);
  } catch (error) {
    writeLine(stderr, error instanceof Error ? error.message : String(error));
    return 2;
  }

  let operations = input.operations;
  let stackName = '';
  if (operations === undefined) {
    try {
      const created = createLifecycleOperations(input.env, { stderr });
      operations = created.operations;
      stackName = created.stackName;
    } catch (error) {
      writeLine(stderr, error instanceof Error ? error.message : String(error));
      return 2;
    }
  }

  try {
    let result: unknown;
    switch (parsed.command) {
      case 'setup':
        result = await operations.setup();
        break;
      case 'up':
        result = await operations.up();
        break;
      case 'status':
        result = await operations.status();
        break;
      case 'down':
        result = await operations.down();
        break;
      case 'teardown': {
        const confirmation =
          parsed.confirmation ??
          (await promptForConfirmation({ stackName, stdin, stdout }));
        result = await operations.teardown(confirmation);
        break;
      }
      case 'start':
        result = await operations.start();
        break;
      case 'profile':
        result = await operations.profile();
        break;
      case 'connect':
        result = await operations.connect();
        break;
      case 'verify':
        result = await operations.verify();
        break;
      case 'disconnect':
        result = await operations.disconnect();
        break;
      case 'stop':
        result = await operations.stop();
        break;
      case 'reset-keys':
        result = await operations.resetKeys();
        break;
    }
    writeLine(stdout, formatStatus(publicResult(result)));
    return 0;
  } catch (error) {
    writeLine(stderr, error instanceof Error ? error.message : String(error));
    return 1;
  }
}

function isMainModule(): boolean {
  const entrypoint = process.argv[1];

  return (
    entrypoint !== undefined &&
    import.meta.url === pathToFileURL(entrypoint).href
  );
}

if (isMainModule()) {
  process.exitCode = await runLifecycleCli({
    argv: process.argv.slice(2),
  });
}
