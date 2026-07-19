import { isIP } from 'node:net';

import type { Ec2InstanceDetails, VpnStackOutputs } from './aws-lifecycle.js';
import type { VpnConfig } from './config.js';

const maximumHandshakeAgeSeconds = 180;

export interface TunnelInspection {
  connected: boolean;
  latestHandshakeEpochSeconds?: number;
}

export interface ProfileInspection {
  exists: boolean;
  mode?: number;
}

export interface RuntimeWorkflowDependencies {
  profilePath: string;
  connect(profilePath: string): Promise<void>;
  disconnect(profilePath: string): Promise<void>;
  inspectTunnel(): Promise<TunnelInspection>;
  resolveDns(hostname: string): Promise<boolean>;
  fetchIpv4(url: string): Promise<string>;
  canReachIpv6(url: string): Promise<boolean>;
  nowEpochSeconds(): number;
  getStackOutputs(stackName: string): Promise<VpnStackOutputs>;
  describeInstance(instanceId: string): Promise<Ec2InstanceDetails>;
  stopAndWait(instanceId: string): Promise<Ec2InstanceDetails>;
  isSsmOnline(instanceId: string): Promise<boolean>;
  inspectProfile(profilePath: string): Promise<ProfileInspection>;
  warn(message: string): void;
}

export interface VerificationResult {
  instanceId: string;
  publicIpv4: string;
  handshakeAgeSeconds: number;
}

export interface VpnStatus {
  stackName: string;
  instanceId: string;
  instanceState: Ec2InstanceDetails['state'];
  publicIpv4?: string;
  ssmOnline: boolean;
  profile: ProfileInspection;
  tunnel: {
    connected: boolean;
    latestHandshakeAgeSeconds?: number;
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'unknown error';
}

function handshakeAge(
  inspection: TunnelInspection,
  nowEpochSeconds: number,
): number {
  if (!inspection.connected) {
    throw new Error('WireGuard tunnel is not connected');
  }
  const latest = inspection.latestHandshakeEpochSeconds;
  if (
    latest === undefined ||
    !Number.isSafeInteger(latest) ||
    latest <= 0 ||
    latest > nowEpochSeconds + 5
  ) {
    throw new Error('WireGuard has no valid latest handshake');
  }
  const age = nowEpochSeconds - latest;
  if (age > maximumHandshakeAgeSeconds) {
    throw new Error(
      `WireGuard handshake is stale (${age}s; maximum ${maximumHandshakeAgeSeconds}s)`,
    );
  }
  return Math.max(0, age);
}

function requireRunningIpv4(instance: Ec2InstanceDetails): string {
  if (instance.state !== 'running') {
    throw new Error(
      `EC2 instance ${instance.instanceId} is ${instance.state}, not running`,
    );
  }
  if (instance.publicIpv4 === undefined || isIP(instance.publicIpv4) !== 4) {
    throw new Error(
      `Running EC2 instance ${instance.instanceId} has no current public IPv4`,
    );
  }
  return instance.publicIpv4;
}

export async function connectVpn(
  dependencies: RuntimeWorkflowDependencies,
): Promise<void> {
  await dependencies.connect(dependencies.profilePath);
}

export async function disconnectVpn(
  dependencies: RuntimeWorkflowDependencies,
): Promise<void> {
  await dependencies.disconnect(dependencies.profilePath);
}

export async function verifyVpn(
  config: VpnConfig,
  dependencies: RuntimeWorkflowDependencies,
): Promise<VerificationResult> {
  try {
    const outputs = await dependencies.getStackOutputs(config.stackName);
    const instance = await dependencies.describeInstance(outputs.instanceId);
    const publicIpv4 = requireRunningIpv4(instance);
    const age = handshakeAge(
      await dependencies.inspectTunnel(),
      dependencies.nowEpochSeconds(),
    );
    if (!(await dependencies.resolveDns(config.dnsProbeHost))) {
      throw new Error(`DNS verification failed for ${config.dnsProbeHost}`);
    }
    const observedIpv4 = (
      await dependencies.fetchIpv4(config.ipv4CheckUrl)
    ).trim();
    if (isIP(observedIpv4) !== 4 || observedIpv4 !== publicIpv4) {
      throw new Error(
        `IPv4 egress does not match EC2 instance ${outputs.instanceId}`,
      );
    }
    if (await dependencies.canReachIpv6(config.ipv6CheckUrl)) {
      throw new Error('IPv6 egress unexpectedly succeeded');
    }
    return {
      instanceId: outputs.instanceId,
      publicIpv4,
      handshakeAgeSeconds: age,
    };
  } catch (error) {
    try {
      await dependencies.disconnect(dependencies.profilePath);
    } catch (disconnectError) {
      dependencies.warn(
        `Unable to disconnect after verification failure: ${errorMessage(disconnectError)}`,
      );
    }
    throw error;
  }
}

export async function downVpn(
  config: VpnConfig,
  dependencies: RuntimeWorkflowDependencies,
): Promise<void> {
  let disconnectError: unknown;
  try {
    await dependencies.disconnect(dependencies.profilePath);
  } catch (error) {
    disconnectError = error;
  }

  const outputs = await dependencies.getStackOutputs(config.stackName);
  await dependencies.stopAndWait(outputs.instanceId);
  if (disconnectError !== undefined) {
    throw disconnectError;
  }
}

export async function statusVpn(
  config: VpnConfig,
  dependencies: RuntimeWorkflowDependencies,
): Promise<VpnStatus> {
  const outputs = await dependencies.getStackOutputs(config.stackName);
  const [instance, ssmOnline, profile, tunnelInspection] = await Promise.all([
    dependencies.describeInstance(outputs.instanceId),
    dependencies.isSsmOnline(outputs.instanceId),
    dependencies.inspectProfile(dependencies.profilePath),
    dependencies.inspectTunnel(),
  ]);
  const latest = tunnelInspection.latestHandshakeEpochSeconds;
  const now = dependencies.nowEpochSeconds();
  const latestHandshakeAgeSeconds =
    latest === undefined ||
    !tunnelInspection.connected ||
    !Number.isSafeInteger(latest) ||
    latest <= 0 ||
    latest > now + 5
      ? undefined
      : Math.max(0, now - latest);

  return {
    stackName: config.stackName,
    instanceId: outputs.instanceId,
    instanceState: instance.state,
    ...(instance.publicIpv4 === undefined
      ? {}
      : { publicIpv4: instance.publicIpv4 }),
    ssmOnline,
    profile,
    tunnel: {
      connected: tunnelInspection.connected,
      ...(latestHandshakeAgeSeconds === undefined
        ? {}
        : { latestHandshakeAgeSeconds }),
    },
  };
}
