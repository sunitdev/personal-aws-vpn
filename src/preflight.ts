import type { VpnConfig } from './config.js';

export interface AwsCallerIdentity {
  accountId: string;
  arn: string;
}

export interface AwsPreflightClient {
  getCallerIdentity(): Promise<AwsCallerIdentity>;
  isInstanceTypeOffered(region: string, instanceType: string): Promise<boolean>;
}

export async function runAwsPreflight(
  config: VpnConfig,
  client: AwsPreflightClient,
): Promise<AwsCallerIdentity> {
  const identity = await client.getCallerIdentity();
  if (identity.accountId.trim() === '' || identity.arn.trim() === '') {
    throw new Error(
      'AWS caller identity is incomplete. Check your AWS credentials.',
    );
  }

  const isOffered = await client.isInstanceTypeOffered(
    config.awsRegion,
    config.instanceType,
  );
  if (!isOffered) {
    throw new Error(
      `${config.instanceType} is not offered in ${config.awsRegion}. Choose an available t4g instance type or AWS region.`,
    );
  }

  return identity;
}
