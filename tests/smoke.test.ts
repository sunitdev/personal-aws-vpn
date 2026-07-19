import { describe, expect, test } from 'vitest';

import { smoke } from '../src/smoke.js';

describe('TypeScript test harness', () => {
  test('imports and executes a TypeScript module', () => {
    expect(smoke()).toBe('personal-aws-vpn');
  });
});
