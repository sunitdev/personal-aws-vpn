import { DescribeStacksCommand } from '@aws-sdk/client-cloudformation';
import {
  DescribeInstancesCommand,
  DescribeInstanceTypeOfferingsCommand,
  StartInstancesCommand,
  StopInstancesCommand,
} from '@aws-sdk/client-ec2';
import {
  DescribeInstanceInformationCommand,
  GetCommandInvocationCommand,
  SendCommandCommand,
} from '@aws-sdk/client-ssm';
import { GetCallerIdentityCommand } from '@aws-sdk/client-sts';
import { isIP } from 'node:net';

import {
  renderServerUserData,
  type ServerUserDataOptions,
} from './server-user-data.js';

export interface AwsCommandClient {
  send(
    command: object,
    options?: { abortSignal?: AbortSignal },
  ): Promise<unknown>;
}

export interface PollClock {
  now(): number;
  sleep(milliseconds: number): Promise<void>;
}

export interface PollPolicy {
  timeoutMs: number;
  initialDelayMs: number;
  maximumDelayMs: number;
}

export const DEFAULT_EC2_POLL_POLICY: Readonly<PollPolicy> = Object.freeze({
  timeoutMs: 5 * 60_000,
  initialDelayMs: 2_000,
  maximumDelayMs: 10_000,
});

export const DEFAULT_SSM_READY_POLL_POLICY: Readonly<PollPolicy> =
  Object.freeze({
    timeoutMs: 10 * 60_000,
    initialDelayMs: 2_000,
    maximumDelayMs: 10_000,
  });

export const DEFAULT_SSM_COMMAND_POLL_POLICY: Readonly<PollPolicy> =
  Object.freeze({
    timeoutMs: 2 * 60_000,
    initialDelayMs: 2_000,
    maximumDelayMs: 10_000,
  });

export const DEFAULT_AWS_REQUEST_TIMEOUT_MS = 30_000;

const systemClock: PollClock = {
  now: () => Date.now(),
  sleep: (milliseconds) =>
    new Promise((resolve) => setTimeout(resolve, milliseconds)),
};

const wireGuardKeyPattern = /^[A-Za-z0-9+/]{43}=$/;

function validatePolicy(policy: PollPolicy): void {
  if (
    !Number.isInteger(policy.timeoutMs) ||
    policy.timeoutMs <= 0 ||
    !Number.isInteger(policy.initialDelayMs) ||
    policy.initialDelayMs <= 0 ||
    !Number.isInteger(policy.maximumDelayMs) ||
    policy.maximumDelayMs < policy.initialDelayMs
  ) {
    throw new Error('Polling policy must contain positive bounded durations');
  }
}

function validateNonEmpty(label: string, value: string): void {
  if (value.trim() === '' || /[\r\n]/.test(value)) {
    throw new Error(`${label} must be a non-empty single-line value`);
  }
}

function validateWireGuardKey(label: string, value: string): void {
  const decoded = wireGuardKeyPattern.test(value)
    ? Buffer.from(value, 'base64')
    : undefined;
  if (
    decoded === undefined ||
    decoded.byteLength !== 32 ||
    decoded.toString('base64') !== value
  ) {
    throw new Error(`${label} must be a WireGuard public key`);
  }
}

function outputString(value: unknown, label: string, context: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new Error(`${context} did not provide ${label}`);
  }
  return value;
}

async function sleepUntilNextPoll(
  clock: PollClock,
  deadline: number,
  delay: number,
): Promise<number> {
  const remaining = deadline - clock.now();
  if (remaining <= 0) {
    return delay;
  }
  await clock.sleep(Math.min(delay, remaining));
  return delay;
}

function nextDelay(delay: number, policy: PollPolicy): number {
  return Math.min(delay * 2, policy.maximumDelayMs);
}

function timeoutError(timeoutMs: number, operation: string): Error {
  return new Error(`Timed out after ${timeoutMs}ms ${operation}`);
}

function errorRecord(error: unknown): Record<string, unknown> | undefined {
  return typeof error === 'object' && error !== null
    ? (error as Record<string, unknown>)
    : undefined;
}

function isCloudFormationStackNotFound(
  error: unknown,
  stackName: string,
): boolean {
  const record = errorRecord(error);
  const message = error instanceof Error ? error.message : undefined;
  return (
    record?.name === 'ValidationError' &&
    message === `Stack with id ${stackName} does not exist`
  );
}

async function sendWithinDeadline(
  client: AwsCommandClient,
  command: object,
  clock: PollClock,
  deadline: number,
  timeoutMs: number,
  operation: string,
): Promise<unknown> {
  const remaining = deadline - clock.now();
  if (remaining <= 0) {
    throw timeoutError(timeoutMs, operation);
  }

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const requestTimeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const error = timeoutError(timeoutMs, operation);
      controller.abort(error);
      reject(error);
    }, remaining);
  });

  try {
    let response: unknown;
    try {
      response = await Promise.race([
        client.send(command, { abortSignal: controller.signal }),
        requestTimeout,
      ]);
    } catch (error) {
      if (controller.signal.aborted) {
        const reason = controller.signal.reason;
        throw reason instanceof Error
          ? reason
          : timeoutError(timeoutMs, operation);
      }
      throw error;
    }
    if (clock.now() >= deadline) {
      throw timeoutError(timeoutMs, operation);
    }
    return response;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export interface VpnStackOutputs {
  instanceId: string;
  wireGuardPort: number;
}

interface DescribeStacksResponse {
  Stacks?: Array<{
    StackName?: string;
    Outputs?: Array<{ OutputKey?: string; OutputValue?: string }>;
  }>;
}

export class AwsCloudFormationAdapter {
  public constructor(
    private readonly client: AwsCommandClient,
    private readonly clock: PollClock = systemClock,
    private readonly requestTimeoutMs = DEFAULT_AWS_REQUEST_TIMEOUT_MS,
  ) {
    if (!Number.isInteger(requestTimeoutMs) || requestTimeoutMs <= 0) {
      throw new Error('AWS request timeout must be a positive integer');
    }
  }

  public async getStackOutputs(stackName: string): Promise<VpnStackOutputs> {
    validateNonEmpty('stackName', stackName);
    let response: DescribeStacksResponse;
    try {
      response = (await sendWithinDeadline(
        this.client,
        new DescribeStacksCommand({ StackName: stackName }),
        this.clock,
        this.clock.now() + this.requestTimeoutMs,
        this.requestTimeoutMs,
        `requesting CloudFormation stack ${stackName}`,
      )) as DescribeStacksResponse;
    } catch (error) {
      if (isCloudFormationStackNotFound(error, stackName)) {
        throw new Error(
          `CloudFormation stack ${stackName} was not found; run make setup first or check AWS_REGION, AWS_PROFILE, and VPN_STACK_NAME`,
        );
      }
      throw error;
    }
    const stacks = response.Stacks ?? [];
    if (stacks.length === 0) {
      throw new Error(`CloudFormation stack ${stackName} was not found`);
    }
    if (stacks.length !== 1 || stacks[0]?.StackName !== stackName) {
      throw new Error(
        `CloudFormation returned an unexpected stack for ${stackName}`,
      );
    }

    const values = new Map(
      (stacks[0].Outputs ?? []).flatMap((output) =>
        output.OutputKey === undefined || output.OutputValue === undefined
          ? []
          : [[output.OutputKey, output.OutputValue] as const],
      ),
    );
    const instanceId = outputString(
      values.get('InstanceId'),
      'InstanceId',
      `CloudFormation stack ${stackName}`,
    );
    const portValue = outputString(
      values.get('WireGuardPort'),
      'WireGuardPort',
      `CloudFormation stack ${stackName}`,
    );
    const wireGuardPort = Number(portValue);
    if (
      !Number.isInteger(wireGuardPort) ||
      wireGuardPort < 1 ||
      wireGuardPort > 65_535
    ) {
      throw new Error(
        `CloudFormation stack ${stackName} has an invalid WireGuardPort`,
      );
    }
    return { instanceId, wireGuardPort };
  }
}

interface CallerIdentityResponse {
  Account?: string;
  Arn?: string;
  UserId?: string;
}

export interface AwsCallerIdentity {
  accountId: string;
  arn: string;
  userId: string;
}

export class AwsStsAdapter {
  public constructor(
    private readonly client: AwsCommandClient,
    private readonly clock: PollClock = systemClock,
    private readonly requestTimeoutMs = DEFAULT_AWS_REQUEST_TIMEOUT_MS,
  ) {
    if (!Number.isInteger(requestTimeoutMs) || requestTimeoutMs <= 0) {
      throw new Error('AWS request timeout must be a positive integer');
    }
  }

  public async getCallerIdentity(): Promise<AwsCallerIdentity> {
    const response = (await sendWithinDeadline(
      this.client,
      new GetCallerIdentityCommand({}),
      this.clock,
      this.clock.now() + this.requestTimeoutMs,
      this.requestTimeoutMs,
      'requesting AWS caller identity',
    )) as CallerIdentityResponse;
    return {
      accountId: outputString(response.Account, 'account ID', 'AWS STS'),
      arn: outputString(response.Arn, 'ARN', 'AWS STS'),
      userId: outputString(response.UserId, 'user ID', 'AWS STS'),
    };
  }
}

export type Ec2InstanceState =
  | 'pending'
  | 'running'
  | 'shutting-down'
  | 'terminated'
  | 'stopping'
  | 'stopped';

export interface Ec2InstanceDetails {
  instanceId: string;
  state: Ec2InstanceState;
  publicIpv4?: string;
}

interface DescribeInstancesResponse {
  Reservations?: Array<{
    Instances?: Array<{
      InstanceId?: string;
      State?: { Name?: string };
      PublicIpAddress?: string;
    }>;
  }>;
}

interface DescribeOfferingsResponse {
  InstanceTypeOfferings?: Array<{
    InstanceType?: string;
    Location?: string;
    LocationType?: string;
  }>;
}

const ec2States = new Set<Ec2InstanceState>([
  'pending',
  'running',
  'shutting-down',
  'terminated',
  'stopping',
  'stopped',
]);

export class AwsEc2Adapter {
  public constructor(
    private readonly client: AwsCommandClient,
    private readonly clock: PollClock = systemClock,
    private readonly pollPolicy: PollPolicy = DEFAULT_EC2_POLL_POLICY,
  ) {
    validatePolicy(pollPolicy);
  }

  public async describeInstance(
    instanceId: string,
  ): Promise<Ec2InstanceDetails> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + this.pollPolicy.timeoutMs;
    return this.describeInstanceWithin(instanceId, deadline);
  }

  private async describeInstanceWithin(
    instanceId: string,
    deadline: number,
  ): Promise<Ec2InstanceDetails> {
    const response = (await sendWithinDeadline(
      this.client,
      new DescribeInstancesCommand({ InstanceIds: [instanceId] }),
      this.clock,
      deadline,
      this.pollPolicy.timeoutMs,
      `waiting for EC2 instance ${instanceId}`,
    )) as DescribeInstancesResponse;
    const instances = (response.Reservations ?? []).flatMap(
      (reservation) => reservation.Instances ?? [],
    );
    if (instances.length !== 1 || instances[0]?.InstanceId !== instanceId) {
      throw new Error(`EC2 instance ${instanceId} was not found exactly once`);
    }
    const instance = instances[0];
    const state = instance.State?.Name;
    if (state === undefined || !ec2States.has(state as Ec2InstanceState)) {
      throw new Error(`EC2 instance ${instanceId} returned an invalid state`);
    }
    if (instance.PublicIpAddress !== undefined) {
      if (isIP(instance.PublicIpAddress) !== 4) {
        throw new Error(
          `EC2 instance ${instanceId} returned an invalid public IPv4`,
        );
      }
      return {
        instanceId,
        state: state as Ec2InstanceState,
        publicIpv4: instance.PublicIpAddress,
      };
    }
    return { instanceId, state: state as Ec2InstanceState };
  }

  public async waitForState(
    instanceId: string,
    desiredState: Ec2InstanceState,
  ): Promise<Ec2InstanceDetails> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + this.pollPolicy.timeoutMs;
    const initial = await this.describeInstanceWithin(instanceId, deadline);
    return this.pollInstance(
      instanceId,
      initial,
      deadline,
      `to reach ${desiredState}`,
      (instance) => instance.state === desiredState,
      desiredState,
    );
  }

  private async pollInstance(
    instanceId: string,
    initial: Ec2InstanceDetails,
    deadline: number,
    description: string,
    isComplete: (instance: Ec2InstanceDetails) => boolean,
    desiredState: Ec2InstanceState,
  ): Promise<Ec2InstanceDetails> {
    let delay = this.pollPolicy.initialDelayMs;
    let instance = initial;
    while (true) {
      if (isComplete(instance)) {
        return instance;
      }
      if (
        instance.state === 'terminated' ||
        (instance.state === 'shutting-down' && desiredState !== 'terminated')
      ) {
        throw new Error(
          `EC2 instance ${instanceId} entered ${instance.state} while waiting ${description}`,
        );
      }
      if (this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${this.pollPolicy.timeoutMs}ms waiting for EC2 instance ${instanceId} ${description}`,
        );
      }
      await sleepUntilNextPoll(this.clock, deadline, delay);
      delay = nextDelay(delay, this.pollPolicy);
      if (this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${this.pollPolicy.timeoutMs}ms waiting for EC2 instance ${instanceId} ${description}`,
        );
      }
      instance = await this.describeInstanceWithin(instanceId, deadline);
    }
  }

  public async startAndWait(instanceId: string): Promise<Ec2InstanceDetails> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + this.pollPolicy.timeoutMs;
    let instance = await this.describeInstanceWithin(instanceId, deadline);
    if (instance.state === 'stopping') {
      instance = await this.pollInstance(
        instanceId,
        instance,
        deadline,
        'to reach stopped before starting',
        (current) => current.state === 'stopped',
        'stopped',
      );
    }
    if (instance.state === 'stopped') {
      await sendWithinDeadline(
        this.client,
        new StartInstancesCommand({ InstanceIds: [instanceId] }),
        this.clock,
        deadline,
        this.pollPolicy.timeoutMs,
        `starting EC2 instance ${instanceId}`,
      );
    } else if (instance.state !== 'pending' && instance.state !== 'running') {
      throw new Error(
        `EC2 instance ${instanceId} cannot start from ${instance.state}`,
      );
    }
    return this.pollInstance(
      instanceId,
      instance,
      deadline,
      'to reach running with a current public IPv4',
      (current) =>
        current.state === 'running' && current.publicIpv4 !== undefined,
      'running',
    );
  }

  public async stopAndWait(instanceId: string): Promise<Ec2InstanceDetails> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + this.pollPolicy.timeoutMs;
    const instance = await this.describeInstanceWithin(instanceId, deadline);
    if (instance.state === 'stopped') {
      return instance;
    }
    if (instance.state === 'running' || instance.state === 'pending') {
      await sendWithinDeadline(
        this.client,
        new StopInstancesCommand({ InstanceIds: [instanceId] }),
        this.clock,
        deadline,
        this.pollPolicy.timeoutMs,
        `stopping EC2 instance ${instanceId}`,
      );
    } else if (instance.state !== 'stopping') {
      throw new Error(
        `EC2 instance ${instanceId} cannot stop from ${instance.state}`,
      );
    }
    return this.pollInstance(
      instanceId,
      instance,
      deadline,
      'to reach stopped',
      (current) => current.state === 'stopped',
      'stopped',
    );
  }

  public async isInstanceTypeOffered(
    region: string,
    instanceType: string,
  ): Promise<boolean> {
    validateNonEmpty('region', region);
    validateNonEmpty('instanceType', instanceType);
    const response = (await sendWithinDeadline(
      this.client,
      new DescribeInstanceTypeOfferingsCommand({
        LocationType: 'region',
        Filters: [
          { Name: 'instance-type', Values: [instanceType] },
          { Name: 'location', Values: [region] },
        ],
      }),
      this.clock,
      this.clock.now() + this.pollPolicy.timeoutMs,
      this.pollPolicy.timeoutMs,
      `checking ${instanceType} availability in ${region}`,
    )) as DescribeOfferingsResponse;
    return (response.InstanceTypeOfferings ?? []).some(
      (offering) =>
        offering.InstanceType === instanceType &&
        offering.LocationType === 'region' &&
        offering.Location === region,
    );
  }
}

interface DescribeInstanceInformationResponse {
  InstanceInformationList?: Array<{
    InstanceId?: string;
    PingStatus?: string;
  }>;
}

interface SendCommandResponse {
  Command?: { CommandId?: string };
}

interface CommandInvocationResponse {
  Status?: string;
  StandardOutputContent?: string;
  StandardErrorContent?: string;
}

export interface SynchronizePeerInput {
  instanceId: string;
  clientPublicKey: string;
  clientIpv4: string;
  clientIpv6: string;
}

export interface BootstrapServerInput extends ServerUserDataOptions {
  instanceId: string;
}

export class AwsSsmAdapter {
  public constructor(
    private readonly client: AwsCommandClient,
    private readonly clock: PollClock = systemClock,
    private readonly readinessPolicy: PollPolicy = DEFAULT_SSM_READY_POLL_POLICY,
    private readonly commandPolicy: PollPolicy = DEFAULT_SSM_COMMAND_POLL_POLICY,
  ) {
    validatePolicy(readinessPolicy);
    validatePolicy(commandPolicy);
  }

  public async isOnline(instanceId: string): Promise<boolean> {
    validateNonEmpty('instanceId', instanceId);
    const timeoutMs = Math.min(
      DEFAULT_AWS_REQUEST_TIMEOUT_MS,
      this.readinessPolicy.timeoutMs,
    );
    const response = (await sendWithinDeadline(
      this.client,
      new DescribeInstanceInformationCommand({
        InstanceInformationFilterList: [
          { key: 'InstanceIds', valueSet: [instanceId] },
        ],
      }),
      this.clock,
      this.clock.now() + timeoutMs,
      timeoutMs,
      `checking SSM instance ${instanceId}`,
    )) as DescribeInstanceInformationResponse;
    const information = response.InstanceInformationList ?? [];
    if (information.length === 0) {
      return false;
    }
    if (information.length !== 1 || information[0]?.InstanceId !== instanceId) {
      throw new Error(`SSM returned an unexpected instance for ${instanceId}`);
    }
    return information[0].PingStatus === 'Online';
  }

  public async waitUntilReady(instanceId: string): Promise<void> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + this.readinessPolicy.timeoutMs;
    let delay = this.readinessPolicy.initialDelayMs;
    let isInitialRequest = true;
    while (true) {
      if (!isInitialRequest && this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${this.readinessPolicy.timeoutMs}ms waiting for SSM instance ${instanceId} to become Online`,
        );
      }
      const response = (await sendWithinDeadline(
        this.client,
        new DescribeInstanceInformationCommand({
          InstanceInformationFilterList: [
            { key: 'InstanceIds', valueSet: [instanceId] },
          ],
        }),
        this.clock,
        deadline,
        this.readinessPolicy.timeoutMs,
        `waiting for SSM instance ${instanceId} to become Online`,
      )) as DescribeInstanceInformationResponse;
      isInitialRequest = false;
      const information = response.InstanceInformationList ?? [];
      if (
        information.length === 1 &&
        information[0]?.InstanceId === instanceId &&
        information[0].PingStatus === 'Online'
      ) {
        return;
      }
      if (this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${this.readinessPolicy.timeoutMs}ms waiting for SSM instance ${instanceId} to become Online`,
        );
      }
      await sleepUntilNextPoll(this.clock, deadline, delay);
      delay = nextDelay(delay, this.readinessPolicy);
    }
  }

  public async getServerPublicKey(instanceId: string): Promise<string> {
    const result = await this.runShellCommand(instanceId, [
      'cat -- /etc/wireguard/server.pub',
    ]);
    const key = result.trim();
    validateWireGuardKey('serverPublicKey', key);
    return key;
  }

  public async bootstrapServer(input: BootstrapServerInput): Promise<void> {
    validateNonEmpty('instanceId', input.instanceId);
    const script = renderServerUserData(input);
    await this.runShellCommand(
      input.instanceId,
      [
        'set -eu',
        'bootstrap_script=$(mktemp /tmp/personal-vpn-bootstrap.XXXXXX)',
        'trap \'rm -f -- "$bootstrap_script"\' EXIT',
        `cat > "$bootstrap_script" <<'PERSONAL_VPN_BOOTSTRAP'\n${script}\nPERSONAL_VPN_BOOTSTRAP`,
        'chmod 0700 "$bootstrap_script"',
        '/bin/bash "$bootstrap_script"',
      ],
      this.readinessPolicy,
    );
  }

  public async waitUntilServerReady(instanceId: string): Promise<void> {
    validateNonEmpty('instanceId', instanceId);
    const timeoutSeconds = Math.max(
      30,
      Math.ceil(this.readinessPolicy.timeoutMs / 1_000),
    );
    await this.runShellCommand(
      instanceId,
      [
        'set -eu',
        `deadline=$((SECONDS + ${timeoutSeconds}))`,
        'while [ "$SECONDS" -lt "$deadline" ]; do',
        '  if [ -s /etc/wireguard/server.pub ] && [ -s /etc/wireguard/wg0.conf ]; then',
        '    exit 0',
        '  fi',
        '  if systemctl is-failed --quiet cloud-final.service; then',
        '    echo "WireGuard bootstrap failed in cloud-final.service" >&2',
        '    systemctl status cloud-final.service --no-pager >&2 || true',
        '    journalctl -u cloud-final.service -n 50 --no-pager >&2 || true',
        '    exit 1',
        '  fi',
        '  if command -v cloud-init >/dev/null 2>&1; then',
        '    cloud_status="$(cloud-init status 2>/dev/null || true)"',
        '    case "$cloud_status" in',
        '      *"status: error"*)',
        '        cloud-init status --long >&2 || true',
        '        exit 1',
        '        ;;',
        '      *"status: done"*)',
        '        echo "WireGuard bootstrap files are missing even though cloud-init is done; run make teardown, then make setup to recreate the instance" >&2',
        '        cloud-init status --long >&2 || true',
        '        exit 1',
        '        ;;',
        '    esac',
        '  fi',
        '  sleep 5',
        'done',
        'echo "Timed out waiting for WireGuard server bootstrap files under /etc/wireguard" >&2',
        'cloud-init status --long >&2 || true',
        'exit 1',
      ],
      this.readinessPolicy,
    );
  }

  public async synchronizePeer(input: SynchronizePeerInput): Promise<void> {
    validateNonEmpty('instanceId', input.instanceId);
    validateWireGuardKey('clientPublicKey', input.clientPublicKey);
    if (isIP(input.clientIpv4) !== 4) {
      throw new Error('clientIpv4 must be an IPv4 address');
    }
    if (isIP(input.clientIpv6) !== 6) {
      throw new Error('clientIpv6 must be an IPv6 address');
    }
    const allowedIps = `${input.clientIpv4}/32,${input.clientIpv6}/128`;
    const commands = [
      'set -eu',
      'umask 077',
      `desired_peer='${input.clientPublicKey}'`,
      `allowed_ips='${allowedIps}'`,
      "config='/etc/wireguard/wg0.conf'",
      'tmp=$(mktemp /etc/wireguard/wg0.conf.XXXXXX)',
      'trap \'rm -f -- "$tmp"\' EXIT',
      `awk -v peer="$desired_peer" -v allowed="$allowed_ips" '
BEGIN { section=""; interfaces=0; preamble_count=0; body_count=0 }
/^\\[Interface\\]$/ {
  if (interfaces != 0 || section != "") exit 42
  interfaces=1
  section="interface"
  next
}
/^\\[Peer\\]$/ {
  if (interfaces != 1) exit 42
  section="peer"
  next
}
/^\\[/ { exit 42 }
section == "" { preamble[++preamble_count]=$0; next }
section == "interface" { body[++body_count]=$0; next }
section == "peer" { next }
END {
  if (interfaces != 1) exit 42
  while (preamble_count > 0 && preamble[preamble_count] == "") preamble_count--
  while (body_count > 0 && body[body_count] == "") body_count--
  for (i=1; i<=preamble_count; i++) print preamble[i]
  if (preamble_count > 0) print ""
  print "[Interface]"
  for (i=1; i<=body_count; i++) print body[i]
  print ""
  print "[Peer]"
  print "PublicKey = " peer
  print "AllowedIPs = " allowed
}
' "$config" > "$tmp"`,
      'chmod 600 "$tmp"',
      'mv -- "$tmp" "$config"',
      'trap - EXIT',
      'for existing_peer in $(wg show wg0 peers); do',
      '  if [ "$existing_peer" != "$desired_peer" ]; then',
      '    wg set wg0 peer "$existing_peer" remove',
      '  fi',
      'done',
      'wg set wg0 peer "$desired_peer" allowed-ips "$allowed_ips"',
    ];
    await this.runShellCommand(input.instanceId, commands);
  }

  private async runShellCommand(
    instanceId: string,
    commands: string[],
    policy: PollPolicy = this.commandPolicy,
  ): Promise<string> {
    validateNonEmpty('instanceId', instanceId);
    const deadline = this.clock.now() + policy.timeoutMs;
    const sendResponse = (await sendWithinDeadline(
      this.client,
      new SendCommandCommand({
        DocumentName: 'AWS-RunShellScript',
        InstanceIds: [instanceId],
        Parameters: { commands },
        TimeoutSeconds: Math.max(30, Math.ceil(policy.timeoutMs / 1_000)),
      }),
      this.clock,
      deadline,
      policy.timeoutMs,
      `waiting for SSM command on ${instanceId}`,
    )) as SendCommandResponse;
    const commandId = outputString(
      sendResponse.Command?.CommandId,
      'command ID',
      'AWS SSM SendCommand',
    );
    return this.waitForCommand(instanceId, commandId, deadline, policy);
  }

  private async waitForCommand(
    instanceId: string,
    commandId: string,
    deadline: number,
    policy: PollPolicy,
  ): Promise<string> {
    let delay = policy.initialDelayMs;
    let isInitialRequest = true;
    while (true) {
      if (!isInitialRequest && this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${policy.timeoutMs}ms waiting for SSM command ${commandId}`,
        );
      }
      let response: CommandInvocationResponse;
      try {
        response = (await sendWithinDeadline(
          this.client,
          new GetCommandInvocationCommand({
            CommandId: commandId,
            InstanceId: instanceId,
          }),
          this.clock,
          deadline,
          policy.timeoutMs,
          `waiting for SSM command ${commandId}`,
        )) as CommandInvocationResponse;
      } catch (error) {
        if (
          !(error instanceof Error) ||
          error.name !== 'InvocationDoesNotExist'
        ) {
          throw error;
        }
        // SSM is eventually consistent immediately after SendCommand.
        response = { Status: 'Pending' };
      }
      isInitialRequest = false;
      if (response.Status === 'Success') {
        return response.StandardOutputContent ?? '';
      }
      if (
        response.Status !== undefined &&
        !['Pending', 'InProgress', 'Delayed', 'Cancelling'].includes(
          response.Status,
        )
      ) {
        const detail = (response.StandardErrorContent ?? '').trim();
        throw new Error(
          `SSM command ${commandId} ended with ${response.Status}${detail === '' ? '' : `: ${detail}`}`,
        );
      }
      if (this.clock.now() >= deadline) {
        throw new Error(
          `Timed out after ${policy.timeoutMs}ms waiting for SSM command ${commandId}`,
        );
      }
      await sleepUntilNextPoll(this.clock, deadline, delay);
      delay = nextDelay(delay, policy);
    }
  }
}
