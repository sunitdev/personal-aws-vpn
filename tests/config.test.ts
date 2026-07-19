import { describe, expect, test } from 'vitest';

import { loadVpnConfig } from '../src/config.js';

interface ExpectedConfigError {
  name: string;
  message: string;
  issues: Array<{ field: string; message: string }>;
}

function configurationIssueFields(env: NodeJS.ProcessEnv): string[] {
  try {
    loadVpnConfig({ env, loadDotenv: false });
  } catch (error) {
    return (error as ExpectedConfigError).issues.map((issue) => issue.field);
  }

  throw new Error('Expected invalid configuration to throw');
}

describe('loadVpnConfig', () => {
  test('loads required region and approved defaults without dotenv', () => {
    const configured = loadVpnConfig({
      env: { AWS_REGION: 'us-east-1' },
      loadDotenv: false,
    });

    expect(configured).toMatchObject({
      awsRegion: 'us-east-1',
      stackName: 'personal-vpn',
      instanceType: 't4g.nano',
      rootVolumeGiB: 8,
      vpcCidr: '10.0.0.0/28',
      wireguardPort: 51820,
      vpnIpv4Cidr: '10.8.0.0/24',
      vpnIpv6Cidr: 'fd42:42:42::/64',
      wireguardMtu: 1380,
      persistentKeepaliveSeconds: 25,
      dnsServers: ['1.1.1.1', '1.0.0.1'],
      ingressCidr: '0.0.0.0/0',
      serverIpv4: '10.8.0.1',
      clientIpv4: '10.8.0.2',
      serverIpv6: 'fd42:42:42::1',
      clientIpv6: 'fd42:42:42::2',
      ipv4CheckUrl: 'https://checkip.amazonaws.com',
      dnsProbeHost: 'example.com',
      ipv6CheckUrl: 'https://api6.ipify.org',
    });
    expect(configured).not.toHaveProperty('awsProfile');
    expect(configured).not.toHaveProperty('budget');
  });

  test('reports every invalid setting with corrective messages and no raw values', () => {
    const invalidEnvironment = {
      AWS_REGION: 'us-gov-west-1',
      VPN_INSTANCE_TYPE: 'm7g.large',
      VPN_ROOT_VOLUME_GIB: '7',
      VPN_VPC_CIDR: '10.8.0.0/29',
      VPN_TUNNEL_IPV4_CIDR: '10.8.0.0/25',
      VPN_TUNNEL_IPV6_CIDR: '2001:db8::/64',
      VPN_WG_PORT: '0',
      VPN_MTU: '1200',
      VPN_PERSISTENT_KEEPALIVE_SECONDS: '70000',
      VPN_DNS: '1.1.1.1,not-an-ip',
      VPN_INGRESS_CIDR: 'not-a-cidr',
      VPN_BUDGET_ALERT_EMAIL: 'not-an-email',
      VPN_MONTHLY_BUDGET_USD: '-1',
    };

    try {
      loadVpnConfig({ env: invalidEnvironment, loadDotenv: false });
      throw new Error('Expected invalid configuration to throw');
    } catch (error) {
      const configError = error as ExpectedConfigError;

      expect(configError.name).toBe('ConfigError');
      expect(configError.issues.map((issue) => issue.field)).toEqual([
        'AWS_REGION',
        'VPN_INSTANCE_TYPE',
        'VPN_ROOT_VOLUME_GIB',
        'VPN_VPC_CIDR',
        'VPN_TUNNEL_IPV4_CIDR',
        'VPN_TUNNEL_IPV6_CIDR',
        'VPN_WG_PORT',
        'VPN_MTU',
        'VPN_PERSISTENT_KEEPALIVE_SECONDS',
        'VPN_DNS',
        'VPN_INGRESS_CIDR',
        'VPN_BUDGET_ALERT_EMAIL',
        'VPN_MONTHLY_BUDGET_USD',
      ]);
      expect(configError.message).toContain('AWS_REGION:');
      expect(configError.message).not.toContain('us-gov-west-1');
    }
  });

  test('rejects absent region, overlapping networks, and unpaired budget settings', () => {
    expect(() =>
      loadVpnConfig({
        env: {
          VPN_VPC_CIDR: '10.8.0.0/24',
          VPN_TUNNEL_IPV4_CIDR: '10.8.0.0/24',
          VPN_MONTHLY_BUDGET_USD: '5',
        },
        loadDotenv: false,
      }),
    ).toThrow('Configuration is invalid');

    try {
      loadVpnConfig({
        env: {
          VPN_VPC_CIDR: '10.8.0.0/24',
          VPN_TUNNEL_IPV4_CIDR: '10.8.0.0/24',
          VPN_MONTHLY_BUDGET_USD: '5',
        },
        loadDotenv: false,
      });
    } catch (error) {
      expect(
        (error as ExpectedConfigError).issues.map((issue) => issue.field),
      ).toEqual(['AWS_REGION', 'VPN_VPC_CIDR', 'VPN_BUDGET_ALERT_EMAIL']);
    }
  });

  test('attributes an email-only budget setting to the missing monthly budget', () => {
    expect(
      configurationIssueFields({
        AWS_REGION: 'us-east-1',
        VPN_BUDGET_ALERT_EMAIL: 'person@example.com',
      }),
    ).toContain('VPN_MONTHLY_BUDGET_USD');
  });

  test.each([
    ['VPN_VPC_CIDR', '10.0.0.1/28'],
    ['VPN_TUNNEL_IPV4_CIDR', '10.8.0.1/24'],
    ['VPN_INGRESS_CIDR', '0.0.0.1/0'],
    ['VPN_VPC_CIDR', '010.0.0.0/28'],
    ['VPN_TUNNEL_IPV4_CIDR', '10.8.0.0/024'],
    ['VPN_TUNNEL_IPV6_CIDR', 'fd42:42:42::1/64'],
  ])('rejects non-canonical CIDR %s=%s', (field, value) => {
    expect(
      configurationIssueFields({
        AWS_REGION: 'us-east-1',
        [field]: value,
      }),
    ).toContain(field);
  });

  test('accepts a complete custom configuration and derives tunnel hosts', () => {
    const configured = loadVpnConfig({
      env: {
        AWS_REGION: 'eu-west-1',
        AWS_PROFILE: 'personal',
        VPN_STACK_NAME: 'vpn-prod',
        VPN_INSTANCE_TYPE: 't4g.small',
        VPN_ROOT_VOLUME_GIB: '16384',
        VPN_VPC_CIDR: '192.168.100.0/24',
        VPN_TUNNEL_IPV4_CIDR: '10.9.0.0/24',
        VPN_TUNNEL_IPV6_CIDR: 'fd12:3456:789a::/64',
        VPN_WG_PORT: '65535',
        VPN_MTU: '1500',
        VPN_PERSISTENT_KEEPALIVE_SECONDS: '0',
        VPN_DNS: '8.8.8.8, 8.8.4.4',
        VPN_INGRESS_CIDR: '203.0.113.0/24',
        VPN_BUDGET_ALERT_EMAIL: 'person@example.com',
        VPN_MONTHLY_BUDGET_USD: '12.50',
        VPN_IPV4_CHECK_URL: 'https://ipv4.example.net/check',
        VPN_DNS_PROBE_HOST: 'vpn-check.example.net',
        VPN_IPV6_CHECK_URL: 'https://ipv6.example.net/check',
      },
      loadDotenv: false,
    });

    expect(configured).toMatchObject({
      awsProfile: 'personal',
      serverIpv4: '10.9.0.1',
      clientIpv4: '10.9.0.2',
      serverIpv6: 'fd12:3456:789a::1',
      clientIpv6: 'fd12:3456:789a::2',
      dnsServers: ['8.8.8.8', '8.8.4.4'],
      budget: { email: 'person@example.com', monthlyUsd: 12.5 },
      ipv4CheckUrl: 'https://ipv4.example.net/check',
      dnsProbeHost: 'vpn-check.example.net',
      ipv6CheckUrl: 'https://ipv6.example.net/check',
    });
  });

  test.each([
    ['VPN_IPV4_CHECK_URL', 'http://checkip.amazonaws.com'],
    ['VPN_IPV4_CHECK_URL', 'https://user:secret@example.com'],
    ['VPN_IPV6_CHECK_URL', 'file:///etc/passwd'],
    ['VPN_DNS_PROBE_HOST', 'example.com\nunsafe'],
    ['VPN_DNS_PROBE_HOST', '-invalid.example'],
  ])('rejects unsafe verification input %s=%s', (field, value) => {
    expect(
      configurationIssueFields({
        AWS_REGION: 'us-east-1',
        [field]: value,
      }),
    ).toContain(field);
  });

  test.each(['--all', 'CDKToolkit', 'vpn\nunsafe', `v${'p'.repeat(128)}`])(
    'rejects an unsafe CloudFormation stack name %s',
    (value) => {
      expect(
        configurationIssueFields({
          AWS_REGION: 'us-east-1',
          VPN_STACK_NAME: value,
        }),
      ).toContain('VPN_STACK_NAME');
    },
  );
});
