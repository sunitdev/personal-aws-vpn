import type { CloudFormationClient } from '@aws-sdk/client-cloudformation';
import type { EC2Client } from '@aws-sdk/client-ec2';
import type { SSMClient } from '@aws-sdk/client-ssm';
import type { STSClient } from '@aws-sdk/client-sts';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';

import {
  AwsCloudFormationAdapter,
  AwsEc2Adapter,
  AwsSsmAdapter,
  AwsStsAdapter,
  DEFAULT_EC2_POLL_POLICY,
  DEFAULT_SSM_COMMAND_POLL_POLICY,
  DEFAULT_SSM_READY_POLL_POLICY,
  type AwsCommandClient,
  type PollClock,
} from '../src/aws-lifecycle.js';

const serverPublicKey = Buffer.alloc(32, 1).toString('base64');
const clientPublicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

const sdkClientCompatibility: [
  CloudFormationClient extends AwsCommandClient ? true : false,
  EC2Client extends AwsCommandClient ? true : false,
  SSMClient extends AwsCommandClient ? true : false,
  STSClient extends AwsCommandClient ? true : false,
] = [true, true, true, true];

interface CapturedCommand {
  name: string;
  input: Record<string, unknown>;
}

function fakeClient(
  responder: (command: CapturedCommand, index: number) => unknown,
): AwsCommandClient & {
  commands: CapturedCommand[];
  abortSignals: AbortSignal[];
} {
  const commands: CapturedCommand[] = [];
  const abortSignals: AbortSignal[] = [];
  return {
    abortSignals,
    commands,
    async send(rawCommand: object, options?: { abortSignal?: AbortSignal }) {
      const command = rawCommand as {
        constructor: { name: string };
        input: Record<string, unknown>;
      };
      const captured = {
        name: command.constructor.name,
        input: command.input,
      };
      commands.push(captured);
      if (options?.abortSignal !== undefined) {
        abortSignals.push(options.abortSignal);
      }
      return responder(captured, commands.length - 1);
    },
  };
}

function fakeClock(): PollClock & { sleeps: number[]; elapsed: number } {
  return {
    elapsed: 0,
    sleeps: [],
    now() {
      return this.elapsed;
    },
    async sleep(milliseconds) {
      this.sleeps.push(milliseconds);
      this.elapsed += milliseconds;
    },
  };
}

function runPeerSyncScript(
  commands: string[],
  initialConfig: string,
): { status: number | null; config: string; stderr: string } {
  const directory = mkdtempSync(join(tmpdir(), 'aws-vpn-peer-sync-'));
  const configPath = join(directory, 'wg0.conf');
  writeFileSync(configPath, initialConfig, { mode: 0o600 });
  const script = commands
    .join('\n')
    .replaceAll('/etc/wireguard/wg0.conf', configPath);
  const wgStub = `wg() {
  if [ "$1" = "show" ]; then
    printf '%s\\n' "${'C'.repeat(43)}=" "${'D'.repeat(43)}="
  fi
  return 0
}
`;
  try {
    const result = spawnSync('bash', ['-c', `${wgStub}${script}`], {
      encoding: 'utf8',
      timeout: 5_000,
    });
    return {
      status: result.status,
      config: readFileSync(configPath, 'utf8'),
      stderr: result.stderr,
    };
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
}

describe('AWS lifecycle adapters', () => {
  test('accepts the corresponding AWS SDK v3 client shapes', () => {
    expect(sdkClientCompatibility).toEqual([true, true, true, true]);
  });
  test('has bounded default polling policies', () => {
    expect(DEFAULT_EC2_POLL_POLICY).toEqual({
      timeoutMs: 300_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 10_000,
    });
    expect(DEFAULT_SSM_READY_POLL_POLICY.timeoutMs).toBe(600_000);
    expect(DEFAULT_SSM_COMMAND_POLL_POLICY.timeoutMs).toBe(120_000);
  });

  test('aborts an SDK request that never resolves within the remaining budget', async () => {
    let signal: AbortSignal | undefined;
    const client: AwsCommandClient = {
      send(_command, options) {
        signal = options?.abortSignal;
        return new Promise(() => undefined);
      },
    };
    const ec2 = new AwsEc2Adapter(client, fakeClock(), {
      timeoutMs: 10,
      initialDelayMs: 1,
      maximumDelayMs: 1,
    });

    await expect(ec2.describeInstance('i-exact')).rejects.toThrow(
      'Timed out after 10ms',
    );
    expect(signal?.aborted).toBe(true);
  });

  test('normalizes an abort-aware SDK rejection to the contextual timeout', async () => {
    const client: AwsCommandClient = {
      send(_command, options) {
        return new Promise((_resolve, reject) => {
          options?.abortSignal?.addEventListener(
            'abort',
            () => reject(new Error('raw SDK abort rejection')),
            { once: true },
          );
        });
      },
    };
    const ec2 = new AwsEc2Adapter(client, fakeClock(), {
      timeoutMs: 10,
      initialDelayMs: 1,
      maximumDelayMs: 1,
    });

    await expect(ec2.describeInstance('i-exact')).rejects.toThrow(
      'Timed out after 10ms waiting for EC2 instance i-exact',
    );
  });

  test('resolves only the named stack and exact required outputs', async () => {
    const client = fakeClient(() => ({
      Stacks: [
        {
          StackName: 'personal-vpn',
          StackStatus: 'CREATE_COMPLETE',
          Outputs: [
            { OutputKey: 'InstanceId', OutputValue: 'i-0123456789abcdef0' },
            { OutputKey: 'PublicIpAddress', OutputValue: '198.51.100.8' },
            { OutputKey: 'WireGuardPort', OutputValue: '51820' },
          ],
        },
      ],
    }));

    const outputs = await new AwsCloudFormationAdapter(client).getStackOutputs(
      'personal-vpn',
    );

    expect(outputs).toEqual({
      instanceId: 'i-0123456789abcdef0',
      wireGuardPort: 51820,
    });
    expect(client.commands).toEqual([
      {
        name: 'DescribeStacksCommand',
        input: { StackName: 'personal-vpn' },
      },
    ]);
    expect(client.abortSignals).toHaveLength(client.commands.length);
  });

  test.each([
    { response: { Stacks: [] }, message: 'was not found' },
    {
      response: {
        Stacks: [{ StackName: 'personal-vpn', Outputs: [] }],
      },
      message: 'InstanceId',
    },
    {
      response: {
        Stacks: [
          {
            StackName: 'personal-vpn',
            Outputs: [
              { OutputKey: 'InstanceId', OutputValue: 'i-123' },
              { OutputKey: 'WireGuardPort', OutputValue: 'bad' },
            ],
          },
        ],
      },
      message: 'WireGuardPort',
    },
  ])('rejects incomplete or invalid stack output: $message', async (entry) => {
    const client = fakeClient(() => entry.response);
    await expect(
      new AwsCloudFormationAdapter(client).getStackOutputs('personal-vpn'),
    ).rejects.toThrow(entry.message);
  });

  test('adds first-run guidance when CloudFormation reports the stack is missing', async () => {
    const client = fakeClient(() => {
      throw Object.assign(
        new Error('Stack with id personal-vpn does not exist'),
        { name: 'ValidationError' },
      );
    });

    await expect(
      new AwsCloudFormationAdapter(client).getStackOutputs('personal-vpn'),
    ).rejects.toThrow(
      'CloudFormation stack personal-vpn was not found; run make setup first',
    );
  });

  test('returns a complete caller identity', async () => {
    const client = fakeClient(() => ({
      Account: '123456789012',
      Arn: 'arn:aws:iam::123456789012:user/test',
      UserId: 'AIDATEST',
    }));

    await expect(
      new AwsStsAdapter(client).getCallerIdentity(),
    ).resolves.toEqual({
      accountId: '123456789012',
      arn: 'arn:aws:iam::123456789012:user/test',
      userId: 'AIDATEST',
    });
    expect(client.commands[0]).toEqual({
      name: 'GetCallerIdentityCommand',
      input: {},
    });
  });

  test('describes only the exact instance and uses the current EC2 public IP', async () => {
    const client = fakeClient(() => ({
      Reservations: [
        {
          Instances: [
            {
              InstanceId: 'i-exact',
              State: { Name: 'running' },
              PublicIpAddress: '203.0.113.44',
            },
          ],
        },
      ],
    }));

    const instance = await new AwsEc2Adapter(client).describeInstance(
      'i-exact',
    );

    expect(instance).toEqual({
      instanceId: 'i-exact',
      state: 'running',
      publicIpv4: '203.0.113.44',
    });
    expect(client.commands[0]).toEqual({
      name: 'DescribeInstancesCommand',
      input: { InstanceIds: ['i-exact'] },
    });
  });

  test('starts, waits with capped exponential polling, and stops exact instance', async () => {
    let description = 0;
    let stopRequested = false;
    const client = fakeClient((command) => {
      if (command.name === 'DescribeInstancesCommand') {
        const states = ['stopped', 'pending', 'pending', 'running'] as const;
        const state = stopRequested
          ? 'stopped'
          : states[Math.min(description++, states.length - 1)];
        return {
          Reservations: [
            {
              Instances: [
                {
                  InstanceId: 'i-exact',
                  State: { Name: state },
                  ...(state === 'running'
                    ? { PublicIpAddress: '198.51.100.20' }
                    : {}),
                },
              ],
            },
          ],
        };
      }
      if (command.name === 'StopInstancesCommand') {
        stopRequested = true;
      }
      return {};
    });
    const clock = fakeClock();
    const ec2 = new AwsEc2Adapter(client, clock, {
      timeoutMs: 60_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 3_000,
    });

    const running = await ec2.startAndWait('i-exact');
    await ec2.stopAndWait('i-exact');

    expect(running.publicIpv4).toBe('198.51.100.20');
    expect(clock.sleeps.slice(0, 2)).toEqual([2_000, 3_000]);
    expect(
      client.commands.filter(
        (command) => command.name === 'StartInstancesCommand',
      ),
    ).toEqual([
      { name: 'StartInstancesCommand', input: { InstanceIds: ['i-exact'] } },
    ]);
    expect(
      client.commands.filter(
        (command) => command.name === 'StopInstancesCommand',
      ),
    ).toEqual([
      { name: 'StopInstancesCommand', input: { InstanceIds: ['i-exact'] } },
    ]);
  });

  test('fails bounded EC2 polling with a useful timeout', async () => {
    const client = fakeClient(() => ({
      Reservations: [
        { Instances: [{ InstanceId: 'i-exact', State: { Name: 'pending' } }] },
      ],
    }));
    const clock = fakeClock();
    const ec2 = new AwsEc2Adapter(client, clock, {
      timeoutMs: 5_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 10_000,
    });

    await expect(ec2.waitForState('i-exact', 'running')).rejects.toThrow(
      'Timed out after 5000ms waiting for EC2 instance i-exact to reach running',
    );
    expect(clock.elapsed).toBe(5_000);
  });

  test('does not accept a response that arrives at the deadline', async () => {
    const clock = fakeClock();
    let calls = 0;
    const client = fakeClient(() => {
      calls += 1;
      if (calls === 2) {
        clock.elapsed = 5_000;
      }
      return {
        Reservations: [
          {
            Instances: [
              {
                InstanceId: 'i-exact',
                State: { Name: calls === 1 ? 'pending' : 'running' },
                PublicIpAddress: '198.51.100.20',
              },
            ],
          },
        ],
      };
    });
    const ec2 = new AwsEc2Adapter(client, clock, {
      timeoutMs: 5_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 2_000,
    });

    await expect(ec2.waitForState('i-exact', 'running')).rejects.toThrow(
      'Timed out after 5000ms',
    );
  });

  test('keeps polling a running instance until its current public IP appears', async () => {
    let calls = 0;
    const client = fakeClient(() => ({
      Reservations: [
        {
          Instances: [
            {
              InstanceId: 'i-exact',
              State: { Name: 'running' },
              ...(calls++ === 0 ? {} : { PublicIpAddress: '198.51.100.20' }),
            },
          ],
        },
      ],
    }));
    const clock = fakeClock();

    const instance = await new AwsEc2Adapter(client, clock).startAndWait(
      'i-exact',
    );

    expect(instance.publicIpv4).toBe('198.51.100.20');
    expect(clock.sleeps).toEqual([2_000]);
  });

  test('checks exact t4g offering in the configured region', async () => {
    const client = fakeClient(() => ({
      InstanceTypeOfferings: [
        {
          InstanceType: 't4g.nano',
          LocationType: 'region',
          Location: 'eu-west-1',
        },
      ],
    }));

    await expect(
      new AwsEc2Adapter(client).isInstanceTypeOffered('eu-west-1', 't4g.nano'),
    ).resolves.toBe(true);
    expect(client.commands[0]).toEqual({
      name: 'DescribeInstanceTypeOfferingsCommand',
      input: {
        LocationType: 'region',
        Filters: [
          { Name: 'instance-type', Values: ['t4g.nano'] },
          { Name: 'location', Values: ['eu-west-1'] },
        ],
      },
    });
  });

  test('waits for exact instance SSM online status', async () => {
    let calls = 0;
    const client = fakeClient(() => ({
      InstanceInformationList:
        calls++ === 0 ? [] : [{ InstanceId: 'i-exact', PingStatus: 'Online' }],
    }));
    const clock = fakeClock();

    await new AwsSsmAdapter(client, clock).waitUntilReady('i-exact');

    expect(clock.sleeps).toEqual([2_000]);
    expect(client.commands[0]).toEqual({
      name: 'DescribeInstanceInformationCommand',
      input: {
        InstanceInformationFilterList: [
          { key: 'InstanceIds', valueSet: ['i-exact'] },
        ],
      },
    });
  });

  test('checks exact instance SSM status once without polling', async () => {
    const client = fakeClient(() => ({
      InstanceInformationList: [
        { InstanceId: 'i-exact', PingStatus: 'ConnectionLost' },
      ],
    }));

    await expect(new AwsSsmAdapter(client).isOnline('i-exact')).resolves.toBe(
      false,
    );
    expect(client.commands).toHaveLength(1);
    expect(client.commands[0]).toEqual({
      name: 'DescribeInstanceInformationCommand',
      input: {
        InstanceInformationFilterList: [
          { key: 'InstanceIds', valueSet: ['i-exact'] },
        ],
      },
    });
  });

  test('bounds SSM readiness polling and never sends after its deadline', async () => {
    const client = fakeClient(() => ({
      InstanceInformationList: [
        { InstanceId: 'i-exact', PingStatus: 'ConnectionLost' },
      ],
    }));
    const clock = fakeClock();
    const ssm = new AwsSsmAdapter(client, clock, {
      timeoutMs: 3_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 10_000,
    });

    await expect(ssm.waitUntilReady('i-exact')).rejects.toThrow(
      'Timed out after 3000ms',
    );
    expect(clock.elapsed).toBe(3_000);
    expect(client.commands).toHaveLength(2);
  });

  test('retrieves and validates the server public key through a narrow command', async () => {
    let invocationCalls = 0;
    const client = fakeClient((command) => {
      if (command.name === 'SendCommandCommand') {
        return { Command: { CommandId: 'cmd-key' } };
      }
      if (invocationCalls++ === 0) {
        const error = new Error('not propagated yet');
        error.name = 'InvocationDoesNotExist';
        throw error;
      }
      return {
        Status: 'Success',
        StandardOutputContent: `${serverPublicKey}\n`,
      };
    });

    const clock = fakeClock();
    await expect(
      new AwsSsmAdapter(client, clock).getServerPublicKey('i-exact'),
    ).resolves.toBe(serverPublicKey);
    expect(clock.sleeps).toEqual([2_000]);
    const send = client.commands[0]!;
    expect(send.name).toBe('SendCommandCommand');
    expect(send.input).toMatchObject({
      DocumentName: 'AWS-RunShellScript',
      InstanceIds: ['i-exact'],
      Parameters: {
        commands: ['cat -- /etc/wireguard/server.pub'],
      },
      TimeoutSeconds: 120,
    });
    expect(send.input).not.toHaveProperty('Targets');
    expect(client.commands[1]).toEqual({
      name: 'GetCommandInvocationCommand',
      input: { CommandId: 'cmd-key', InstanceId: 'i-exact' },
    });
    expect(client.commands[2]).toEqual(client.commands[1]);
  });

  test('waits for WireGuard bootstrap files with the readiness timeout', async () => {
    const client = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-bootstrap' } }
        : { Status: 'Success', StandardOutputContent: '' },
    );

    await new AwsSsmAdapter(client).waitUntilServerReady('i-exact');

    const send = client.commands[0]!;
    expect(send.input).toMatchObject({
      DocumentName: 'AWS-RunShellScript',
      InstanceIds: ['i-exact'],
      TimeoutSeconds: 600,
    });
    expect(send.input).not.toHaveProperty('Targets');
    const commands = (send.input.Parameters as { commands: string[] }).commands;
    expect(commands.join('\n')).toContain('/etc/wireguard/server.pub');
    expect(commands.join('\n')).toContain('/etc/wireguard/wg0.conf');
    expect(commands.join('\n')).toContain(
      'systemctl is-failed --quiet cloud-final.service',
    );
    expect(commands.join('\n')).toContain(
      'journalctl -u cloud-final.service -n 50 --no-pager',
    );
    expect(commands.join('\n')).toContain('cloud-init status --long');
    expect(commands.join('\n')).toContain('run make teardown, then make setup');
  });

  test('repairs bootstrap through SSM with public server config only', async () => {
    const privateSentinel = 'NEVER-SEND-PRIVATE-KEY';
    const client = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-repair' } }
        : { Status: 'Success', StandardOutputContent: '' },
    );

    const inputWithUnrelatedSecret = {
      instanceId: 'i-exact',
      wireguardPort: 51820,
      wireguardMtu: 1420,
      vpnIpv4Cidr: '10.0.0.0/24',
      vpnIpv6Cidr: 'fd00::/64',
      serverIpv4: '10.0.0.1',
      serverIpv6: 'fd00::1',
      clientIpv4: '10.0.0.2',
      clientIpv6: 'fd00::2',
      clientPublicKey,
      clientPrivateKey: privateSentinel,
    };
    await new AwsSsmAdapter(client).bootstrapServer(inputWithUnrelatedSecret);

    const serialized = JSON.stringify(client.commands);
    expect(serialized).toContain(clientPublicKey);
    expect(serialized).not.toContain(privateSentinel);
    const send = client.commands[0]!;
    expect(send.input).toMatchObject({
      DocumentName: 'AWS-RunShellScript',
      InstanceIds: ['i-exact'],
      TimeoutSeconds: 600,
    });
    expect(send.input).not.toHaveProperty('Targets');
    const commands = (send.input.Parameters as { commands: string[] }).commands;
    expect(commands.join('\n')).toContain('/bin/bash "$bootstrap_script"');
    expect(commands.join('\n')).toContain('fallocate -l 1G "$bootstrap_swap"');
    expect(commands.join('\n')).toContain(
      'dnf install -y wireguard-tools iptables-nft',
    );
    expect(commands.join('\n')).toContain(`PublicKey = ${clientPublicKey}`);
  });

  test('synchronizes one peer with public data only and no broad targeting', async () => {
    const privateSentinel = 'NEVER-SEND-PRIVATE-KEY';
    const client = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-sync' } }
        : { Status: 'Success', StandardOutputContent: '' },
    );
    const ssm = new AwsSsmAdapter(client);

    const inputWithUnrelatedSecret = {
      instanceId: 'i-exact',
      clientPublicKey,
      clientIpv4: '10.0.0.2',
      clientIpv6: 'fd00::2',
      clientPrivateKey: privateSentinel,
    };
    await ssm.synchronizePeer(inputWithUnrelatedSecret);

    const serialized = JSON.stringify(client.commands);
    expect(serialized).toContain(clientPublicKey);
    expect(serialized).toContain('10.0.0.2/32,fd00::2/128');
    expect(serialized).not.toContain(privateSentinel);
    const send = client.commands[0]!;
    expect(send.input).toMatchObject({
      DocumentName: 'AWS-RunShellScript',
      InstanceIds: ['i-exact'],
    });
    expect(send.input).not.toHaveProperty('Targets');
    const commands = (send.input.Parameters as { commands: string[] }).commands;
    expect(commands.join('\n')).toContain('wg show wg0 peers');
    expect(commands.join('\n')).toContain('wg set wg0 peer');
    expect(commands.join('\n')).toContain('/etc/wireguard/wg0.conf');
  });

  test('generated peer script canonicalizes zero, one, or multiple peers and is idempotent', async () => {
    const client = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-sync' } }
        : { Status: 'Success', StandardOutputContent: '' },
    );
    await new AwsSsmAdapter(client).synchronizePeer({
      instanceId: 'i-exact',
      clientPublicKey,
      clientIpv4: '10.0.0.2',
      clientIpv6: 'fd00::2',
    });
    const commands = (
      client.commands[0]!.input.Parameters as { commands: string[] }
    ).commands;
    const interfaceConfig = `[Interface]
PrivateKey = SERVER-PRIVATE-SENTINEL
Address = 10.0.0.1/24
`;
    const oldPeer = `[Peer]
PublicKey = ${'E'.repeat(43)}=
AllowedIPs = 10.0.0.8/32
`;

    for (const initial of [
      interfaceConfig,
      `${interfaceConfig}\n${oldPeer}`,
      `${interfaceConfig}\n${oldPeer}\n${oldPeer}`,
    ]) {
      const first = runPeerSyncScript(commands, initial);
      expect(first.status, first.stderr).toBe(0);
      expect(first.config).toBe(`[Interface]
PrivateKey = SERVER-PRIVATE-SENTINEL
Address = 10.0.0.1/24

[Peer]
PublicKey = ${clientPublicKey}
AllowedIPs = 10.0.0.2/32,fd00::2/128
`);
      const second = runPeerSyncScript(commands, first.config);
      expect(second.status, second.stderr).toBe(0);
      expect(second.config).toBe(first.config);
    }
  });

  test('generated peer script rejects malformed configuration without replacing it', async () => {
    const client = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-sync' } }
        : { Status: 'Success', StandardOutputContent: '' },
    );
    await new AwsSsmAdapter(client).synchronizePeer({
      instanceId: 'i-exact',
      clientPublicKey,
      clientIpv4: '10.0.0.2',
      clientIpv6: 'fd00::2',
    });
    const commands = (
      client.commands[0]!.input.Parameters as { commands: string[] }
    ).commands;
    const malformed = `[Interface]
PrivateKey = SERVER-PRIVATE-SENTINEL
[Peer
PublicKey = ${clientPublicKey}
`;

    const result = runPeerSyncScript(commands, malformed);

    expect(result.status).not.toBe(0);
    expect(result.config).toBe(malformed);
  });

  test('rejects unsafe peer data before sending any SSM command', async () => {
    const client = fakeClient(() => ({}));

    await expect(
      new AwsSsmAdapter(client).synchronizePeer({
        instanceId: 'i-exact',
        clientPublicKey: `${clientPublicKey}\nrm -rf /`,
        clientIpv4: '10.0.0.2',
        clientIpv6: 'fd00::2',
      }),
    ).rejects.toThrow('clientPublicKey');
    expect(client.commands).toEqual([]);
  });

  test('rejects syntactically plausible but non-canonical WireGuard keys', async () => {
    const client = fakeClient(() => ({}));
    const nonCanonicalKey = `${clientPublicKey.slice(0, -2)}B=`;

    await expect(
      new AwsSsmAdapter(client).synchronizePeer({
        instanceId: 'i-exact',
        clientPublicKey: nonCanonicalKey,
        clientIpv4: '10.0.0.2',
        clientIpv6: 'fd00::2',
      }),
    ).rejects.toThrow('clientPublicKey');
    expect(client.commands).toEqual([]);
  });

  test('reports terminal SSM failures and bounds command polling', async () => {
    const failureClient = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-fail' } }
        : {
            Status: 'Failed',
            StandardErrorContent: 'permission denied',
          },
    );
    await expect(
      new AwsSsmAdapter(failureClient).getServerPublicKey('i-exact'),
    ).rejects.toThrow('permission denied');

    const timeoutClient = fakeClient((command) =>
      command.name === 'SendCommandCommand'
        ? { Command: { CommandId: 'cmd-timeout' } }
        : { Status: 'InProgress' },
    );
    const clock = fakeClock();
    const ssm = new AwsSsmAdapter(timeoutClient, clock, undefined, {
      timeoutMs: 3_000,
      initialDelayMs: 2_000,
      maximumDelayMs: 10_000,
    });
    await expect(ssm.getServerPublicKey('i-exact')).rejects.toThrow(
      'Timed out after 3000ms waiting for SSM command cmd-timeout',
    );
    expect(clock.elapsed).toBe(3_000);
    expect(timeoutClient.commands[0]!.input.TimeoutSeconds).toBe(30);
  });
});
