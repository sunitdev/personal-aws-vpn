import { Writable } from 'node:stream';
import { describe, expect, test } from 'vitest';

import {
  lifecycleCommands,
  runLifecycleCli,
  type LifecycleOperations,
} from '../src/cli.js';

class MemoryWritable extends Writable {
  value = '';

  override _write(
    chunk: Buffer | string,
    _encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ): void {
    this.value += chunk.toString();
    callback();
  }
}

function fakeOperations(events: string[] = []): LifecycleOperations {
  return {
    setup: async () => {
      events.push('setup');
      return { command: 'setup' };
    },
    up: async () => {
      events.push('up');
      return { command: 'up' };
    },
    status: async () => {
      events.push('status');
      return { command: 'status' };
    },
    down: async () => {
      events.push('down');
      return { command: 'down' };
    },
    teardown: async (confirmation) => {
      events.push(`teardown:${confirmation}`);
      return { command: 'teardown' };
    },
    start: async () => {
      events.push('start');
      return { command: 'start' };
    },
    profile: async () => {
      events.push('profile');
      return { command: 'profile' };
    },
    connect: async () => {
      events.push('connect');
      return { command: 'connect' };
    },
    verify: async () => {
      events.push('verify');
      return { command: 'verify' };
    },
    disconnect: async () => {
      events.push('disconnect');
      return { command: 'disconnect' };
    },
    stop: async () => {
      events.push('stop');
      return { command: 'stop' };
    },
    resetKeys: async () => {
      events.push('reset-keys');
      return { command: 'reset-keys' };
    },
  };
}

describe('lifecycle CLI', () => {
  test.each(lifecycleCommands)(
    'dispatches %s without live AWS or privileged networking',
    async (command) => {
      const stdout = new MemoryWritable();
      const stderr = new MemoryWritable();
      const events: string[] = [];
      const argv =
        command === 'teardown'
          ? [command, '--confirm', 'personal-vpn']
          : [command];

      const exitCode = await runLifecycleCli({
        argv,
        stdout,
        stderr,
        operations: fakeOperations(events),
      });

      expect(exitCode).toBe(0);
      expect(stderr.value).toBe('');
      expect(JSON.parse(stdout.value) as unknown).toEqual({
        command,
      });
      expect(events).toEqual([
        command === 'teardown' ? 'teardown:personal-vpn' : command,
      ]);
    },
  );

  test('uses exit code 2 for invalid usage', async () => {
    const stderr = new MemoryWritable();

    await expect(
      runLifecycleCli({
        argv: ['connect', '--confirm', 'personal-vpn'],
        stderr,
        operations: fakeOperations(),
      }),
    ).resolves.toBe(2);
    expect(stderr.value).toContain('--confirm is only valid with teardown');
  });

  test('uses exit code 1 for operational failures without leaking internals', async () => {
    const stderr = new MemoryWritable();
    const operations = fakeOperations();
    operations.verify = async () => {
      throw new Error('verification failed');
    };

    await expect(
      runLifecycleCli({
        argv: ['verify'],
        stderr,
        operations,
      }),
    ).resolves.toBe(1);
    expect(stderr.value).toBe('verification failed\n');
  });
});
