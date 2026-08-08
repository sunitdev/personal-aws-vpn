import { describe, expect, test } from 'vitest';

import { loadVpnConfig } from '../src/config.js';
import {
  profileVpn,
  resetKeysVpn,
  setupVpn,
  startVpn,
  stopVpn,
  teardownVpn,
  type SetupWorkflowDependencies,
} from '../src/setup-workflows.js';

const clientPublicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const serverPublicKey = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';

function config() {
  return loadVpnConfig({
    env: { AWS_REGION: 'eu-west-1', AWS_PROFILE: 'personal' },
    loadDotenv: false,
  });
}

function dependencies(overrides: Partial<SetupWorkflowDependencies> = {}) {
  const events: string[] = [];
  const warnings: string[] = [];
  const deps: SetupWorkflowDependencies = {
    checkPrerequisites: async (commands) => {
      events.push(`prerequisites:${commands.join(',')}`);
    },
    getCallerIdentity: async () => {
      events.push('identity');
      return {
        accountId: '123456789012',
        arn: 'arn:aws:iam::123456789012:user/test',
      };
    },
    isInstanceTypeOffered: async (region, instanceType) => {
      events.push(`offering:${region}:${instanceType}`);
      return true;
    },
    reportTarget: (target) => {
      events.push(
        `target:${target.accountId}:${target.arn}:${target.region}:${target.stackName}`,
      );
    },
    ensureClientKeyPair: async () => {
      events.push('keys');
      return {
        publicKey: clientPublicKey,
        generation: 'generation-1',
        created: true,
      };
    },
    runCdk: async (input) => {
      events.push(`cdk:${input.args[0]}`);
    },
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
    startAndWait: async (instanceId) => {
      events.push(`start:${instanceId}`);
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
    waitUntilReady: async (instanceId) => {
      events.push(`ssm-ready:${instanceId}`);
    },
    waitUntilServerReady: async (instanceId) => {
      events.push(`server-ready:${instanceId}`);
    },
    bootstrapServer: async (input) => {
      events.push(
        `bootstrap-server:${input.instanceId}:${input.clientPublicKey}`,
      );
    },
    synchronizePeer: async (input) => {
      events.push(`sync:${input.instanceId}:${input.clientPublicKey}`);
    },
    getServerPublicKey: async (instanceId) => {
      events.push(`server-key:${instanceId}`);
      return serverPublicKey;
    },
    writeProfile: async (input) => {
      events.push(`profile:${input.endpointIpv4}:${input.serverPublicKey}`);
      return { path: '/repo/.state/wg0.conf' };
    },
    warn: (message) => warnings.push(message),
    ...overrides,
  };
  return { deps, events, warnings };
}

describe('setup workflow', () => {
  test('preflights, deploys the exact target, configures one peer, writes a profile, and stops', async () => {
    const { deps, events } = dependencies();
    const cdkCalls: Array<{ args: readonly string[]; env: NodeJS.ProcessEnv }> =
      [];
    deps.runCdk = async (input) => {
      cdkCalls.push(input);
      events.push(`cdk:${input.args[0]}`);
    };

    const result = await setupVpn(config(), deps);

    expect(result).toEqual({
      accountId: '123456789012',
      region: 'eu-west-1',
      stackName: 'personal-vpn',
      instanceId: 'i-exact',
      profilePath: '/repo/.state/wg0.conf',
    });
    expect(events).toEqual([
      'prerequisites:pnpm,wg,wg-quick',
      'identity',
      'offering:eu-west-1:t4g.nano',
      'target:123456789012:arn:aws:iam::123456789012:user/test:eu-west-1:personal-vpn',
      'keys',
      'cdk:bootstrap',
      'cdk:deploy',
      'outputs:personal-vpn',
      'start:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
      `sync:i-exact:${clientPublicKey}`,
      'server-key:i-exact',
      `profile:198.51.100.22:${serverPublicKey}`,
      'stop:i-exact',
    ]);
    expect(cdkCalls).toEqual([
      {
        args: ['bootstrap', 'aws://123456789012/eu-west-1'],
        env: expect.objectContaining({
          AWS_PROFILE: 'personal',
          AWS_REGION: 'eu-west-1',
        }),
      },
      {
        args: [
          'deploy',
          'PersonalAwsVpn',
          '--app',
          'node --import tsx bin/app.ts',
          '--require-approval',
          'broadening',
        ],
        env: expect.objectContaining({
          AWS_PROFILE: 'personal',
          AWS_REGION: 'eu-west-1',
          VPN_CLIENT_PUBLIC_KEY: clientPublicKey,
        }),
      },
    ]);
    expect(JSON.stringify(result)).not.toContain(clientPublicKey);
  });

  test('repeat setup reuses the local pair and remains convergent', async () => {
    const { deps, events } = dependencies({
      ensureClientKeyPair: async () => ({
        publicKey: clientPublicKey,
        generation: 'generation-1',
        created: false,
      }),
    });

    await setupVpn(config(), deps);

    expect(events.filter((event) => event === 'cdk:deploy')).toHaveLength(1);
    expect(events).toContain(`sync:i-exact:${clientPublicKey}`);
    expect(events.at(-1)).toBe('stop:i-exact');
  });

  test('repairs bootstrap once when the deployed instance is not server-ready', async () => {
    let readinessChecks = 0;
    const { deps, events, warnings } = dependencies({
      waitUntilServerReady: async (instanceId) => {
        events.push(`server-ready:${instanceId}`);
        if (readinessChecks++ === 0) {
          throw new Error('cloud-final failed\nfull journal follows');
        }
      },
    });

    const result = await setupVpn(config(), deps);

    expect(result.instanceId).toBe('i-exact');
    expect(events).toEqual([
      'prerequisites:pnpm,wg,wg-quick',
      'identity',
      'offering:eu-west-1:t4g.nano',
      'target:123456789012:arn:aws:iam::123456789012:user/test:eu-west-1:personal-vpn',
      'keys',
      'cdk:bootstrap',
      'cdk:deploy',
      'outputs:personal-vpn',
      'start:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
      `bootstrap-server:i-exact:${clientPublicKey}`,
      'server-ready:i-exact',
      `sync:i-exact:${clientPublicKey}`,
      'server-key:i-exact',
      `profile:198.51.100.22:${serverPublicKey}`,
      'stop:i-exact',
    ]);
    expect(warnings).toEqual([
      'Waiting for WireGuard bootstrap on i-exact',
      'WireGuard bootstrap was not ready on i-exact; attempting SSM bootstrap repair: cloud-final failed',
    ]);
  });

  test('best-effort stops the exact instance after a post-deploy failure', async () => {
    const { deps, events } = dependencies({
      synchronizePeer: async () => {
        throw new Error('peer synchronization failed');
      },
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      'peer synchronization failed',
    );
    expect(events).toContain('stop:i-exact');
  });

  test('preserves the original failure when best-effort stop also fails', async () => {
    const warnings: string[] = [];
    const { deps } = dependencies({
      synchronizePeer: async () => {
        throw new Error('peer synchronization failed');
      },
      stopAndWait: async () => {
        throw new Error('stop failed');
      },
      warn: (message) => warnings.push(message),
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      'peer synchronization failed',
    );
    expect(warnings).toEqual([
      'Waiting for WireGuard bootstrap on i-exact',
      'Unable to stop i-exact after setup failure: stop failed',
    ]);
  });

  test('re-resolves exact outputs and stops after a transient output failure', async () => {
    let outputCalls = 0;
    const { deps, events } = dependencies({
      getStackOutputs: async (stackName) => {
        events.push(`outputs:${stackName}`);
        if (outputCalls++ === 0) {
          throw new Error('output lookup failed');
        }
        return { instanceId: 'i-exact', wireGuardPort: 51820 };
      },
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      'output lookup failed',
    );
    expect(
      events.filter((event) => event === 'outputs:personal-vpn'),
    ).toHaveLength(2);
    expect(events).toContain('stop:i-exact');
  });

  test('stops an exact existing output instance after deploy fails', async () => {
    const { deps, events } = dependencies({
      runCdk: async (input) => {
        events.push(`cdk:${input.args[0]}`);
        if (input.args[0] === 'deploy') {
          throw new Error('deploy failed');
        }
      },
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow('deploy failed');
    expect(events).toContain('outputs:personal-vpn');
    expect(events).toContain('stop:i-exact');
  });

  test('does not send an injected private-key field to CDK or SSM', async () => {
    const privateSentinel = 'NEVER-SEND-PRIVATE-KEY';
    const captured: unknown[] = [];
    const { deps } = dependencies({
      ensureClientKeyPair: async () =>
        ({
          publicKey: clientPublicKey,
          generation: 'generation-1',
          created: true,
          privateKey: privateSentinel,
        }) as Awaited<
          ReturnType<SetupWorkflowDependencies['ensureClientKeyPair']>
        >,
      runCdk: async (input) => {
        captured.push(input);
      },
      synchronizePeer: async (input) => {
        captured.push(input);
      },
      writeProfile: async (input) => {
        captured.push(input);
        return { path: '/repo/.state/wg0.conf' };
      },
    });

    const result = await setupVpn(config(), deps);

    expect(JSON.stringify({ captured, result })).not.toContain(privateSentinel);
  });

  test('does not mutate local state or invoke CDK when AWS preflight fails', async () => {
    const { deps, events } = dependencies({
      isInstanceTypeOffered: async () => false,
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      't4g.nano is not offered',
    );
    expect(events).toEqual(['prerequisites:pnpm,wg,wg-quick', 'identity']);
  });

  test('fails closed and stops when deployed WireGuard port differs from config', async () => {
    const { deps, events } = dependencies({
      getStackOutputs: async (stackName) => {
        events.push(`outputs:${stackName}`);
        return { instanceId: 'i-exact', wireGuardPort: 41194 };
      },
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      'deployed WireGuard port 41194 does not match configured port 51820',
    );
    expect(events).toContain('stop:i-exact');
    expect(events).not.toContain('start:i-exact');
  });

  test('preserves SSM readiness timeout and stops the exact instance', async () => {
    const { deps, events } = dependencies({
      waitUntilReady: async (instanceId) => {
        events.push(`ssm-ready:${instanceId}`);
        throw new Error('Timed out waiting for SSM readiness');
      },
    });

    await expect(setupVpn(config(), deps)).rejects.toThrow(
      'Timed out waiting for SSM readiness',
    );
    expect(events).toContain('ssm-ready:i-exact');
    expect(events).toContain('stop:i-exact');
  });
});

describe('start and profile workflows', () => {
  test('starts the exact stack output instance and waits for SSM', async () => {
    const { deps, events } = dependencies();

    await expect(startVpn(config(), deps)).resolves.toEqual({
      instanceId: 'i-exact',
      publicIpv4: '198.51.100.22',
    });
    expect(events).toEqual([
      'outputs:personal-vpn',
      'start:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
    ]);
  });

  test('refreshes the profile only from a currently running exact instance', async () => {
    const { deps, events } = dependencies();

    await expect(profileVpn(config(), deps)).resolves.toEqual({
      instanceId: 'i-exact',
      publicIpv4: '198.51.100.22',
      profilePath: '/repo/.state/wg0.conf',
    });
    expect(events).toEqual([
      'outputs:personal-vpn',
      'describe:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
      'server-key:i-exact',
      `profile:198.51.100.22:${serverPublicKey}`,
    ]);
  });

  test('profile refuses to start or write for a stopped instance', async () => {
    const { deps, events } = dependencies({
      describeInstance: async (instanceId) => {
        events.push(`describe:${instanceId}`);
        return { instanceId, state: 'stopped' };
      },
    });

    await expect(profileVpn(config(), deps)).rejects.toThrow(
      'EC2 instance i-exact must be running before profile refresh',
    );
    expect(events).toEqual(['outputs:personal-vpn', 'describe:i-exact']);
  });

  test('profile refuses endpoint generation when stack port drifted', async () => {
    const { deps, events } = dependencies({
      getStackOutputs: async (stackName) => {
        events.push(`outputs:${stackName}`);
        return { instanceId: 'i-exact', wireGuardPort: 41194 };
      },
    });

    await expect(profileVpn(config(), deps)).rejects.toThrow(
      'deployed WireGuard port 41194 does not match configured port 51820',
    );
    expect(events).toEqual(['outputs:personal-vpn']);
  });
});

describe('stop, teardown, and key reset workflows', () => {
  test('stops the exact stack output instance', async () => {
    const { deps, events } = dependencies();

    await expect(stopVpn(config(), deps)).resolves.toEqual({
      instanceId: 'i-exact',
    });
    expect(events).toEqual(['outputs:personal-vpn', 'stop:i-exact']);
  });

  test('teardown requires exact confirmation before any side effects', async () => {
    const { deps, events } = dependencies();

    await expect(
      teardownVpn(
        config(),
        {
          profilePath: '/repo/.state/wg0.conf',
          disconnect: async (profilePath) => {
            events.push(`disconnect:${profilePath}`);
          },
          getStackOutputs: deps.getStackOutputs,
          stopAndWait: deps.stopAndWait,
          runCdk: deps.runCdk,
          warn: deps.warn,
        },
        { confirmation: 'wrong-stack' },
      ),
    ).rejects.toThrow('confirmation must exactly match');
    expect(events).toEqual([]);
  });

  test('teardown disconnects, stops the exact instance, and destroys only the configured stack', async () => {
    const { deps, events } = dependencies();
    const cdkCalls: Array<{ args: readonly string[]; env: NodeJS.ProcessEnv }> =
      [];

    await teardownVpn(
      config(),
      {
        profilePath: '/repo/.state/wg0.conf',
        disconnect: async (profilePath) => {
          events.push(`disconnect:${profilePath}`);
        },
        getStackOutputs: deps.getStackOutputs,
        stopAndWait: deps.stopAndWait,
        runCdk: async (input) => {
          cdkCalls.push(input);
          events.push(`cdk:${input.args[0]}:${input.args[1]}`);
        },
        warn: deps.warn,
      },
      { confirmation: 'personal-vpn' },
    );

    expect(events).toEqual([
      'disconnect:/repo/.state/wg0.conf',
      'outputs:personal-vpn',
      'stop:i-exact',
      'cdk:destroy:PersonalAwsVpn',
    ]);
    expect(cdkCalls).toEqual([
      {
        args: [
          'destroy',
          'PersonalAwsVpn',
          '--app',
          'node --import tsx bin/app.ts',
          '--force',
        ],
        env: expect.objectContaining({
          AWS_PROFILE: 'personal',
          AWS_REGION: 'eu-west-1',
          VPN_CLIENT_PUBLIC_KEY: clientPublicKey,
        }),
      },
    ]);
    expect(JSON.stringify(cdkCalls)).not.toContain('CDKToolkit');
  });

  test('reset-keys stages, syncs, promotes, and writes a refreshed profile', async () => {
    const { deps, events } = dependencies();
    const resetEvents: string[] = [];

    await expect(
      resetKeysVpn(config(), {
        ensureClientKeyPair: async () => {
          resetEvents.push('ensure-old');
          return {
            publicKey: clientPublicKey,
            generation: 'generation-1',
            created: false,
          };
        },
        stageClientKeyPair: async () => {
          resetEvents.push('stage-new');
          return {
            publicKey: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
            generation: 'generation-2',
          };
        },
        promoteClientKeyPair: async (generation) => {
          resetEvents.push(`promote:${generation}`);
          return {
            publicKey:
              generation === 'generation-2'
                ? 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC='
                : clientPublicKey,
            generation,
          };
        },
        getStackOutputs: deps.getStackOutputs,
        startAndWait: deps.startAndWait,
        waitUntilReady: deps.waitUntilReady,
        waitUntilServerReady: deps.waitUntilServerReady,
        synchronizePeer: async (input) => {
          resetEvents.push(`sync:${input.clientPublicKey}`);
        },
        getServerPublicKey: deps.getServerPublicKey,
        writeProfile: deps.writeProfile,
        warn: deps.warn,
      }),
    ).resolves.toEqual({
      instanceId: 'i-exact',
      publicIpv4: '198.51.100.22',
      generation: 'generation-2',
      profilePath: '/repo/.state/wg0.conf',
    });
    expect(resetEvents).toEqual([
      'ensure-old',
      'stage-new',
      'sync:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
      'promote:generation-2',
    ]);
    expect(events).toEqual([
      'outputs:personal-vpn',
      'start:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
      'server-key:i-exact',
      `profile:198.51.100.22:${serverPublicKey}`,
    ]);
  });

  test('reset-keys preserves the old local pointer when server sync fails', async () => {
    const { deps, events } = dependencies();
    const resetEvents: string[] = [];

    await expect(
      resetKeysVpn(config(), {
        ensureClientKeyPair: async () => ({
          publicKey: clientPublicKey,
          generation: 'generation-1',
          created: false,
        }),
        stageClientKeyPair: async () => ({
          publicKey: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
          generation: 'generation-2',
        }),
        promoteClientKeyPair: async (generation) => {
          resetEvents.push(`promote:${generation}`);
          return { publicKey: clientPublicKey, generation };
        },
        getStackOutputs: deps.getStackOutputs,
        startAndWait: deps.startAndWait,
        waitUntilReady: deps.waitUntilReady,
        waitUntilServerReady: deps.waitUntilServerReady,
        synchronizePeer: async () => {
          throw new Error('sync failed');
        },
        getServerPublicKey: deps.getServerPublicKey,
        writeProfile: deps.writeProfile,
        warn: deps.warn,
      }),
    ).rejects.toThrow('sync failed');
    expect(resetEvents).toEqual([]);
    expect(events).toEqual([
      'outputs:personal-vpn',
      'start:i-exact',
      'ssm-ready:i-exact',
      'server-ready:i-exact',
    ]);
  });

  test('reset-keys restores the previous peer and local pointer after post-promote failure', async () => {
    const warnings: string[] = [];
    const syncs: string[] = [];
    const promotions: string[] = [];

    await expect(
      resetKeysVpn(config(), {
        ensureClientKeyPair: async () => ({
          publicKey: clientPublicKey,
          generation: 'generation-1',
          created: false,
        }),
        stageClientKeyPair: async () => ({
          publicKey: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
          generation: 'generation-2',
        }),
        promoteClientKeyPair: async (generation) => {
          promotions.push(generation);
          return { publicKey: clientPublicKey, generation };
        },
        getStackOutputs: async () => ({
          instanceId: 'i-exact',
          wireGuardPort: 51820,
        }),
        startAndWait: async (instanceId) => ({
          instanceId,
          state: 'running',
          publicIpv4: '198.51.100.22',
        }),
        waitUntilReady: async () => undefined,
        waitUntilServerReady: async () => undefined,
        synchronizePeer: async (input) => {
          syncs.push(input.clientPublicKey);
        },
        getServerPublicKey: async () => {
          throw new Error('server key failed');
        },
        writeProfile: async () => {
          throw new Error('must not write profile');
        },
        warn: (message) => warnings.push(message),
      }),
    ).rejects.toThrow('server key failed');

    expect(syncs).toEqual([
      'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
      clientPublicKey,
    ]);
    expect(promotions).toEqual(['generation-2', 'generation-1']);
    expect(warnings).toEqual(['Waiting for WireGuard bootstrap on i-exact']);
  });
});
