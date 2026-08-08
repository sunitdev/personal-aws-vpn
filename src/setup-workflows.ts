import { isIP } from 'node:net';

import { CDK_STACK_ID } from './cdk-stack.js';
import type { VpnConfig } from './config.js';
import type {
  AwsCallerIdentity as LifecycleCallerIdentity,
  BootstrapServerInput,
  Ec2InstanceDetails,
  SynchronizePeerInput,
  VpnStackOutputs,
} from './aws-lifecycle.js';
import type {
  EnsureClientKeyPairResult,
  PromoteClientKeyPairResult,
  StageClientKeyPairResult,
  WriteProfileInput,
} from './local-wireguard.js';
import { runAwsPreflight, type AwsCallerIdentity } from './preflight.js';

export interface CdkCommandInput {
  args: readonly string[];
  env: NodeJS.ProcessEnv;
}

export interface DeploymentTarget extends AwsCallerIdentity {
  region: string;
  stackName: string;
}

export interface SetupWorkflowDependencies {
  checkPrerequisites(commands: readonly string[]): Promise<void>;
  getCallerIdentity(): Promise<AwsCallerIdentity | LifecycleCallerIdentity>;
  isInstanceTypeOffered(region: string, instanceType: string): Promise<boolean>;
  reportTarget(target: DeploymentTarget): void;
  ensureClientKeyPair(): Promise<EnsureClientKeyPairResult>;
  runCdk(input: CdkCommandInput): Promise<void>;
  getStackOutputs(stackName: string): Promise<VpnStackOutputs>;
  describeInstance(instanceId: string): Promise<Ec2InstanceDetails>;
  startAndWait(instanceId: string): Promise<Ec2InstanceDetails>;
  stopAndWait(instanceId: string): Promise<Ec2InstanceDetails>;
  waitUntilReady(instanceId: string): Promise<void>;
  waitUntilServerReady(instanceId: string): Promise<void>;
  bootstrapServer(input: BootstrapServerInput): Promise<void>;
  synchronizePeer(input: SynchronizePeerInput): Promise<void>;
  getServerPublicKey(instanceId: string): Promise<string>;
  writeProfile(input: WriteProfileInput): Promise<{ path: string }>;
  warn(message: string): void;
}

export interface SetupWorkflowResult {
  accountId: string;
  region: string;
  stackName: string;
  instanceId: string;
  profilePath: string;
}

export interface StartedVpn {
  instanceId: string;
  publicIpv4: string;
}

export interface StoppedVpn {
  instanceId: string;
}

export interface ProfileWorkflowResult extends StartedVpn {
  profilePath: string;
}

export interface TeardownWorkflowDependencies {
  profilePath: string;
  disconnect(profilePath: string): Promise<void>;
  getStackOutputs(stackName: string): Promise<VpnStackOutputs>;
  stopAndWait(instanceId: string): Promise<Ec2InstanceDetails>;
  runCdk(input: CdkCommandInput): Promise<void>;
  warn(message: string): void;
}

export interface TeardownWorkflowOptions {
  confirmation: string;
}

export interface ResetKeysWorkflowDependencies {
  ensureClientKeyPair(): Promise<EnsureClientKeyPairResult>;
  stageClientKeyPair(): Promise<StageClientKeyPairResult>;
  promoteClientKeyPair(generation: string): Promise<PromoteClientKeyPairResult>;
  getStackOutputs(stackName: string): Promise<VpnStackOutputs>;
  startAndWait(instanceId: string): Promise<Ec2InstanceDetails>;
  waitUntilReady(instanceId: string): Promise<void>;
  waitUntilServerReady(instanceId: string): Promise<void>;
  synchronizePeer(input: SynchronizePeerInput): Promise<void>;
  getServerPublicKey(instanceId: string): Promise<string>;
  writeProfile(input: WriteProfileInput): Promise<{ path: string }>;
  warn(message: string): void;
}

export interface ResetKeysWorkflowResult {
  instanceId: string;
  publicIpv4: string;
  generation: string;
  profilePath: string;
}

function awsEnvironment(config: VpnConfig): NodeJS.ProcessEnv {
  return {
    AWS_REGION: config.awsRegion,
    ...(config.awsProfile === undefined
      ? {}
      : { AWS_PROFILE: config.awsProfile }),
  };
}

function requireRunningPublicIpv4(
  instance: Ec2InstanceDetails,
  action: string,
): string {
  if (instance.state !== 'running') {
    throw new Error(
      `EC2 instance ${instance.instanceId} must be running before ${action}`,
    );
  }
  if (instance.publicIpv4 === undefined || isIP(instance.publicIpv4) !== 4) {
    throw new Error(
      `Running EC2 instance ${instance.instanceId} has no current public IPv4`,
    );
  }
  return instance.publicIpv4;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'unknown error';
}

function firstErrorLine(error: unknown): string {
  return errorMessage(error).split('\n', 1)[0] ?? 'unknown error';
}

function serverBootstrapInput(
  config: VpnConfig,
  instanceId: string,
  clientPublicKey: string,
): BootstrapServerInput {
  return {
    clientIpv4: config.clientIpv4,
    clientIpv6: config.clientIpv6,
    clientPublicKey,
    instanceId,
    serverIpv4: config.serverIpv4,
    serverIpv6: config.serverIpv6,
    vpnIpv4Cidr: config.vpnIpv4Cidr,
    vpnIpv6Cidr: config.vpnIpv6Cidr,
    wireguardMtu: config.wireguardMtu,
    wireguardPort: config.wireguardPort,
  };
}

function requireMatchingWireGuardPort(
  config: VpnConfig,
  outputs: VpnStackOutputs,
): void {
  if (outputs.wireGuardPort !== config.wireguardPort) {
    throw new Error(
      `The deployed WireGuard port ${outputs.wireGuardPort} does not match configured port ${config.wireguardPort}; run setup to reconcile the stack`,
    );
  }
}

export async function setupVpn(
  config: VpnConfig,
  dependencies: SetupWorkflowDependencies,
): Promise<SetupWorkflowResult> {
  await dependencies.checkPrerequisites(['pnpm', 'wg', 'wg-quick']);
  const identity = await runAwsPreflight(config, {
    getCallerIdentity: dependencies.getCallerIdentity,
    isInstanceTypeOffered: dependencies.isInstanceTypeOffered,
  });
  dependencies.reportTarget({
    ...identity,
    region: config.awsRegion,
    stackName: config.stackName,
  });

  const clientKeys = await dependencies.ensureClientKeyPair();
  const baseEnvironment = awsEnvironment(config);
  await dependencies.runCdk({
    args: ['bootstrap', `aws://${identity.accountId}/${config.awsRegion}`],
    env: baseEnvironment,
  });
  let instanceId: string | undefined;
  try {
    await dependencies.runCdk({
      args: [
        'deploy',
        CDK_STACK_ID,
        '--app',
        'node --import tsx bin/app.ts',
        '--require-approval',
        'broadening',
      ],
      env: {
        ...baseEnvironment,
        VPN_CLIENT_PUBLIC_KEY: clientKeys.publicKey,
      },
    });
    const outputs = await dependencies.getStackOutputs(config.stackName);
    instanceId = outputs.instanceId;
    requireMatchingWireGuardPort(config, outputs);
    const running = await dependencies.startAndWait(instanceId);
    const publicIpv4 = requireRunningPublicIpv4(running, 'setup');
    await dependencies.waitUntilReady(instanceId);
    dependencies.warn(`Waiting for WireGuard bootstrap on ${instanceId}`);
    try {
      await dependencies.waitUntilServerReady(instanceId);
    } catch (error) {
      dependencies.warn(
        `WireGuard bootstrap was not ready on ${instanceId}; attempting SSM bootstrap repair: ${firstErrorLine(error)}`,
      );
      await dependencies.bootstrapServer(
        serverBootstrapInput(config, instanceId, clientKeys.publicKey),
      );
      await dependencies.waitUntilServerReady(instanceId);
    }
    await dependencies.synchronizePeer({
      instanceId,
      clientPublicKey: clientKeys.publicKey,
      clientIpv4: config.clientIpv4,
      clientIpv6: config.clientIpv6,
    });
    const serverPublicKey = await dependencies.getServerPublicKey(instanceId);
    const profile = await dependencies.writeProfile({
      config,
      endpointIpv4: publicIpv4,
      serverPublicKey,
    });
    await dependencies.stopAndWait(instanceId);
    return {
      accountId: identity.accountId,
      region: config.awsRegion,
      stackName: config.stackName,
      instanceId,
      profilePath: profile.path,
    };
  } catch (error) {
    if (instanceId === undefined) {
      try {
        instanceId = (await dependencies.getStackOutputs(config.stackName))
          .instanceId;
      } catch (lookupError) {
        dependencies.warn(
          `Unable to resolve an exact instance after setup failure: ${errorMessage(lookupError)}`,
        );
      }
    }
    if (instanceId !== undefined) {
      try {
        await dependencies.stopAndWait(instanceId);
      } catch (stopError) {
        dependencies.warn(
          `Unable to stop ${instanceId} after setup failure: ${errorMessage(stopError)}`,
        );
      }
    }
    throw error;
  }
}

export async function startVpn(
  config: VpnConfig,
  dependencies: SetupWorkflowDependencies,
): Promise<StartedVpn> {
  const outputs = await dependencies.getStackOutputs(config.stackName);
  const running = await dependencies.startAndWait(outputs.instanceId);
  const publicIpv4 = requireRunningPublicIpv4(running, 'start completion');
  await dependencies.waitUntilReady(outputs.instanceId);
  dependencies.warn(`Waiting for WireGuard bootstrap on ${outputs.instanceId}`);
  await dependencies.waitUntilServerReady(outputs.instanceId);
  return { instanceId: outputs.instanceId, publicIpv4 };
}

export async function stopVpn(
  config: VpnConfig,
  dependencies: Pick<
    SetupWorkflowDependencies,
    'getStackOutputs' | 'stopAndWait'
  >,
): Promise<StoppedVpn> {
  const outputs = await dependencies.getStackOutputs(config.stackName);
  await dependencies.stopAndWait(outputs.instanceId);
  return { instanceId: outputs.instanceId };
}

export async function profileVpn(
  config: VpnConfig,
  dependencies: SetupWorkflowDependencies,
): Promise<ProfileWorkflowResult> {
  const outputs = await dependencies.getStackOutputs(config.stackName);
  requireMatchingWireGuardPort(config, outputs);
  const instance = await dependencies.describeInstance(outputs.instanceId);
  const publicIpv4 = requireRunningPublicIpv4(instance, 'profile refresh');
  await dependencies.waitUntilReady(outputs.instanceId);
  dependencies.warn(`Waiting for WireGuard bootstrap on ${outputs.instanceId}`);
  await dependencies.waitUntilServerReady(outputs.instanceId);
  const serverPublicKey = await dependencies.getServerPublicKey(
    outputs.instanceId,
  );
  const profile = await dependencies.writeProfile({
    config,
    endpointIpv4: publicIpv4,
    serverPublicKey,
  });
  return {
    instanceId: outputs.instanceId,
    publicIpv4,
    profilePath: profile.path,
  };
}

export async function teardownVpn(
  config: VpnConfig,
  dependencies: TeardownWorkflowDependencies,
  options: TeardownWorkflowOptions,
): Promise<void> {
  if (config.stackName === 'CDKToolkit') {
    throw new Error('Refusing to teardown CDKToolkit');
  }
  if (options.confirmation !== config.stackName) {
    throw new Error(
      `Teardown confirmation must exactly match ${config.stackName}`,
    );
  }

  try {
    await dependencies.disconnect(dependencies.profilePath);
  } catch (error) {
    dependencies.warn(
      `Unable to disconnect before teardown: ${errorMessage(error)}`,
    );
  }

  try {
    const outputs = await dependencies.getStackOutputs(config.stackName);
    await dependencies.stopAndWait(outputs.instanceId);
  } catch (error) {
    dependencies.warn(
      `Unable to stop the exact VPN instance before teardown: ${errorMessage(error)}`,
    );
  }

  await dependencies.runCdk({
    args: [
      'destroy',
      CDK_STACK_ID,
      '--app',
      'node --import tsx bin/app.ts',
      '--force',
    ],
    env: {
      ...awsEnvironment(config),
      VPN_CLIENT_PUBLIC_KEY: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    },
  });
}

export async function resetKeysVpn(
  config: VpnConfig,
  dependencies: ResetKeysWorkflowDependencies,
): Promise<ResetKeysWorkflowResult> {
  const original = await dependencies.ensureClientKeyPair();
  const staged = await dependencies.stageClientKeyPair();
  const outputs = await dependencies.getStackOutputs(config.stackName);
  const running = await dependencies.startAndWait(outputs.instanceId);
  const publicIpv4 = requireRunningPublicIpv4(running, 'key rotation');
  await dependencies.waitUntilReady(outputs.instanceId);
  dependencies.warn(`Waiting for WireGuard bootstrap on ${outputs.instanceId}`);
  await dependencies.waitUntilServerReady(outputs.instanceId);

  let serverPeerUpdated = false;
  try {
    await dependencies.synchronizePeer({
      instanceId: outputs.instanceId,
      clientPublicKey: staged.publicKey,
      clientIpv4: config.clientIpv4,
      clientIpv6: config.clientIpv6,
    });
    serverPeerUpdated = true;
    await dependencies.promoteClientKeyPair(staged.generation);
    const serverPublicKey = await dependencies.getServerPublicKey(
      outputs.instanceId,
    );
    const profile = await dependencies.writeProfile({
      config,
      endpointIpv4: publicIpv4,
      serverPublicKey,
    });
    return {
      instanceId: outputs.instanceId,
      publicIpv4,
      generation: staged.generation,
      profilePath: profile.path,
    };
  } catch (error) {
    if (serverPeerUpdated) {
      try {
        await dependencies.synchronizePeer({
          instanceId: outputs.instanceId,
          clientPublicKey: original.publicKey,
          clientIpv4: config.clientIpv4,
          clientIpv6: config.clientIpv6,
        });
      } catch (rollbackError) {
        dependencies.warn(
          `Unable to restore the previous server peer after key rotation failure: ${errorMessage(rollbackError)}`,
        );
      }
      try {
        await dependencies.promoteClientKeyPair(original.generation);
      } catch (rollbackError) {
        dependencies.warn(
          `Unable to restore the previous local key pointer after key rotation failure: ${errorMessage(rollbackError)}`,
        );
      }
    }
    throw error;
  }
}
