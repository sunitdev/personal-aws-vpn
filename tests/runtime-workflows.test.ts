import { describe, expect, test } from 'vitest';

import { loadVpnConfig } from '../src/config.js';
import {
  connectVpn,
  disconnectVpn,
  downVpn,
  statusVpn,
  verifyVpn,
  type RuntimeWorkflowDependencies,
} from '../src/runtime-workflows.js';

const privateSentinel = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

function config() {
  return loadVpnConfig({
    env: { AWS_REGION: 'eu-west-1' },
    loadDotenv: false,
  });
}

function dependencies(overrides: Partial<RuntimeWorkflowDependencies> = {}) {
  const events: string[] = [];
  const warnings: string[] = [];
  const deps: RuntimeWorkflowDependencies = {
    profilePath: '/repo/.state/wg0.conf',
    connect: async (profilePath) => {
      events.push(`connect:${profilePath}`);
    },
    disconnect: async (profilePath) => {
      events.push(`disconnect:${profilePath}`);
    },
    inspectTunnel: async () => ({
      connected: true,
      latestHandshakeEpochSeconds: 1_999_900,
    }),
    resolveDns: async (hostname) => {
      events.push(`dns:${hostname}`);
      return true;
    },
    fetchIpv4: async (url) => {
      events.push(`ipv4:${url}`);
      return '198.51.100.22';
    },
    canReachIpv6: async (url) => {
      events.push(`ipv6:${url}`);
      return false;
    },
    nowEpochSeconds: () => 2_000_000,
    getStackOutputs: async (stackName) => {
      events.push(`outputs:${stackName}`);
      return { instanceId: 'i-exact', wireGuardPort: 51820 };
    },
    describeInstance: async (instanceId) => {
      events.push(`describe:${instanceId}`);
      return {
        instanceId,
        state: 'running',
        publicIpv4: '198.51.100.22',
      };
    },
    stopAndWait: async (instanceId) => {
      events.push(`stop:${instanceId}`);
      return { instanceId, state: 'stopped' };
    },
    isSsmOnline: async (instanceId) => {
      events.push(`ssm:${instanceId}`);
      return true;
    },
    inspectProfile: async (profilePath) => {
      events.push(`profile:${profilePath}`);
      return { exists: true, mode: 0o600 };
    },
    warn: (message) => warnings.push(message),
    ...overrides,
  };
  return { deps, events, warnings };
}

describe('local tunnel workflows', () => {
  test('connects and disconnects the exact local profile', async () => {
    const { deps, events } = dependencies();

    await connectVpn(deps);
    await disconnectVpn(deps);

    expect(events).toEqual([
      'connect:/repo/.state/wg0.conf',
      'disconnect:/repo/.state/wg0.conf',
    ]);
  });

  test('verifies a fresh handshake, DNS, matching IPv4, and rejected IPv6', async () => {
    const { deps, events } = dependencies();

    await expect(verifyVpn(config(), deps)).resolves.toEqual({
      instanceId: 'i-exact',
      publicIpv4: '198.51.100.22',
      handshakeAgeSeconds: 100,
    });
    expect(events).toEqual([
      'outputs:personal-vpn',
      'describe:i-exact',
      'dns:example.com',
      'ipv4:https://checkip.amazonaws.com',
      'ipv6:https://api6.ipify.org',
    ]);
  });

  test.each([
    {
      name: 'missing tunnel',
      overrides: {
        inspectTunnel: async () => ({ connected: false }),
      },
      message: 'WireGuard tunnel is not connected',
    },
    {
      name: 'stale handshake',
      overrides: {
        inspectTunnel: async () => ({
          connected: true,
          latestHandshakeEpochSeconds: 1_999_000,
        }),
      },
      message: 'WireGuard handshake is stale',
    },
    {
      name: 'DNS failure',
      overrides: { resolveDns: async () => false },
      message: 'DNS verification failed',
    },
    {
      name: 'wrong IPv4',
      overrides: { fetchIpv4: async () => '203.0.113.9' },
      message: 'IPv4 egress does not match',
    },
    {
      name: 'IPv6 leak',
      overrides: { canReachIpv6: async () => true },
      message: 'IPv6 egress unexpectedly succeeded',
    },
  ])('disconnects after $name and leaves EC2 running', async (entry) => {
    const { deps, events } = dependencies(
      entry.overrides as Partial<RuntimeWorkflowDependencies>,
    );

    await expect(verifyVpn(config(), deps)).rejects.toThrow(entry.message);
    expect(events).toContain('disconnect:/repo/.state/wg0.conf');
    expect(events).not.toContain('stop:i-exact');
  });

  test('preserves verification failure when rollback disconnect fails', async () => {
    const { deps, warnings } = dependencies({
      resolveDns: async () => false,
      disconnect: async () => {
        throw new Error('sudo failed');
      },
    });

    await expect(verifyVpn(config(), deps)).rejects.toThrow(
      'DNS verification failed',
    );
    expect(warnings).toEqual([
      'Unable to disconnect after verification failure: sudo failed',
    ]);
  });

  test('down stops the exact instance even when disconnect fails', async () => {
    const { deps, events } = dependencies({
      disconnect: async () => {
        events.push('disconnect-failed');
        throw new Error('disconnect failed');
      },
    });

    await expect(downVpn(config(), deps)).rejects.toThrow('disconnect failed');
    expect(events).toEqual([
      'disconnect-failed',
      'outputs:personal-vpn',
      'stop:i-exact',
    ]);
  });
});

describe('status workflow', () => {
  test('returns only redacted infrastructure and local state', async () => {
    const { deps } = dependencies();

    const status = await statusVpn(config(), deps);

    expect(status).toEqual({
      stackName: 'personal-vpn',
      instanceId: 'i-exact',
      instanceState: 'running',
      publicIpv4: '198.51.100.22',
      ssmOnline: true,
      profile: { exists: true, mode: 0o600 },
      tunnel: {
        connected: true,
        latestHandshakeAgeSeconds: 100,
      },
    });
    expect(JSON.stringify(status)).not.toContain(privateSentinel);
  });

  test('omits handshake age when the local tunnel timestamp is disconnected or in the future', async () => {
    const disconnected = dependencies({
      inspectTunnel: async () => ({
        connected: false,
        latestHandshakeEpochSeconds: 1_999_900,
      }),
    });
    await expect(statusVpn(config(), disconnected.deps)).resolves.toMatchObject(
      {
        tunnel: { connected: false },
      },
    );
    expect(
      (await statusVpn(config(), disconnected.deps)).tunnel,
    ).not.toHaveProperty('latestHandshakeAgeSeconds');

    const future = dependencies({
      inspectTunnel: async () => ({
        connected: true,
        latestHandshakeEpochSeconds: 2_000_010,
      }),
    });
    expect((await statusVpn(config(), future.deps)).tunnel).toEqual({
      connected: true,
    });
  });
});
