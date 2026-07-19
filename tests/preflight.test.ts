import { describe, expect, test } from 'vitest';

import { loadVpnConfig } from '../src/config.js';
import { runAwsPreflight } from '../src/preflight.js';

const config = loadVpnConfig({
  env: { AWS_REGION: 'eu-west-1' },
  loadDotenv: false,
});

describe('runAwsPreflight', () => {
  test('returns the injected AWS identity when the configured type is offered', async () => {
    const calls: string[] = [];
    const client = {
      async getCallerIdentity() {
        calls.push('identity');
        return {
          accountId: '123456789012',
          arn: 'arn:aws:iam::123456789012:user/personal',
        };
      },
      async isInstanceTypeOffered(region: string, instanceType: string) {
        calls.push(`${region}/${instanceType}`);
        return true;
      },
    };

    await expect(runAwsPreflight(config, client)).resolves.toEqual({
      accountId: '123456789012',
      arn: 'arn:aws:iam::123456789012:user/personal',
    });
    expect(calls).toEqual(['identity', 'eu-west-1/t4g.nano']);
  });

  test('rejects incomplete identity before checking availability', async () => {
    let availabilityChecked = false;
    const client = {
      async getCallerIdentity() {
        return { accountId: '', arn: '' };
      },
      async isInstanceTypeOffered() {
        availabilityChecked = true;
        return true;
      },
    };

    await expect(runAwsPreflight(config, client)).rejects.toThrow(
      'AWS caller identity is incomplete',
    );
    expect(availabilityChecked).toBe(false);
  });

  test('reports the configured region and type when availability is false', async () => {
    const client = {
      async getCallerIdentity() {
        return {
          accountId: '123456789012',
          arn: 'arn:aws:iam::123456789012:user/personal',
        };
      },
      async isInstanceTypeOffered() {
        return false;
      },
    };

    await expect(runAwsPreflight(config, client)).rejects.toThrow(
      't4g.nano is not offered in eu-west-1',
    );
  });
});
