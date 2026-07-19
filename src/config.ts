import { config as loadDotenvFile } from 'dotenv';

export interface VpnConfig {
  awsRegion: string;
  awsProfile?: string;
  stackName: string;
  instanceType: `t4g.${string}`;
  rootVolumeGiB: number;
  vpcCidr: string;
  wireguardPort: number;
  vpnIpv4Cidr: string;
  vpnIpv6Cidr: string;
  wireguardMtu: number;
  persistentKeepaliveSeconds: number;
  dnsServers: string[];
  ingressCidr: string;
  serverIpv4: string;
  clientIpv4: string;
  serverIpv6: string;
  clientIpv6: string;
  ipv4CheckUrl: string;
  dnsProbeHost: string;
  ipv6CheckUrl: string;
  budget?: {
    email: string;
    monthlyUsd: number;
  };
}

export interface LoadVpnConfigOptions {
  env?: NodeJS.ProcessEnv;
  envFile?: string;
  loadDotenv?: boolean;
}

export interface ConfigIssue {
  field: string;
  message: string;
}

export class ConfigError extends Error {
  readonly issues: readonly ConfigIssue[];

  constructor(issues: readonly ConfigIssue[]) {
    super(
      `Configuration is invalid: ${issues
        .map((issue) => `${issue.field}: ${issue.message}`)
        .join('; ')}`,
    );
    this.name = 'ConfigError';
    this.issues = issues;
  }
}

interface Ipv4Cidr {
  address: number;
  network: number;
  prefix: number;
}

interface Ipv6Cidr {
  address: bigint;
  network: bigint;
  prefix: number;
}

const defaults = {
  stackName: 'personal-vpn',
  instanceType: 't4g.nano',
  rootVolumeGiB: '8',
  vpcCidr: '10.0.0.0/28',
  vpnIpv4Cidr: '10.8.0.0/24',
  vpnIpv6Cidr: 'fd42:42:42::/64',
  wireguardPort: '51820',
  wireguardMtu: '1380',
  persistentKeepaliveSeconds: '25',
  dnsServers: '1.1.1.1,1.0.0.1',
  ingressCidr: '0.0.0.0/0',
  ipv4CheckUrl: 'https://checkip.amazonaws.com',
  dnsProbeHost: 'example.com',
  ipv6CheckUrl: 'https://api6.ipify.org',
} as const;

function environmentValue(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback?: string,
): string {
  return env[name] ?? fallback ?? '';
}

function parseInteger(raw: string): number | undefined {
  if (!/^\d+$/.test(raw)) {
    return undefined;
  }

  const number = Number(raw);
  return Number.isSafeInteger(number) ? number : undefined;
}

function parsePositiveNumber(raw: string): number | undefined {
  if (raw.trim() === '') {
    return undefined;
  }

  const number = Number(raw);
  return Number.isFinite(number) ? number : undefined;
}

function parseIpv4(address: string): number | undefined {
  const octets = address.split('.');
  if (octets.length !== 4) {
    return undefined;
  }

  let value = 0;
  for (const octet of octets) {
    if (!/^(0|[1-9]\d{0,2})$/.test(octet)) {
      return undefined;
    }
    const number = Number(octet);
    if (!Number.isInteger(number) || number < 0 || number > 255) {
      return undefined;
    }
    value = value * 256 + number;
  }

  return value;
}

function parseCidrPrefix(
  rawPrefix: string,
  maximum: number,
): number | undefined {
  if (!/^(0|[1-9]\d{0,2})$/.test(rawPrefix)) {
    return undefined;
  }

  const prefix = Number(rawPrefix);
  return prefix <= maximum ? prefix : undefined;
}

function parseIpv4Cidr(cidr: string): Ipv4Cidr | undefined {
  const [address, rawPrefix, ...rest] = cidr.split('/');
  if (address === undefined || rawPrefix === undefined || rest.length > 0) {
    return undefined;
  }

  const parsedAddress = parseIpv4(address);
  const prefix = parseCidrPrefix(rawPrefix, 32);
  if (parsedAddress === undefined || prefix === undefined) {
    return undefined;
  }

  const blockSize = 2 ** (32 - prefix);
  const network = Math.floor(parsedAddress / blockSize) * blockSize;
  if (parsedAddress !== network) {
    return undefined;
  }

  return {
    address: parsedAddress,
    network,
    prefix,
  };
}

function isPrivateIpv4(cidr: Ipv4Cidr): boolean {
  const firstOctet = Math.floor(cidr.network / 2 ** 24);
  const secondOctet = Math.floor((cidr.network % 2 ** 24) / 2 ** 16);

  return (
    firstOctet === 10 ||
    (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) ||
    (firstOctet === 192 && secondOctet === 168)
  );
}

function ipv4CidrsOverlap(first: Ipv4Cidr, second: Ipv4Cidr): boolean {
  const firstSize = 2 ** (32 - first.prefix);
  const secondSize = 2 ** (32 - second.prefix);
  return (
    first.network <= second.network + secondSize - 1 &&
    second.network <= first.network + firstSize - 1
  );
}

function formatIpv4(value: number): string {
  return [24, 16, 8, 0]
    .map((shift) => Math.floor(value / 2 ** shift) % 256)
    .join('.');
}

function parseIpv6(address: string): bigint | undefined {
  if (
    address === '' ||
    address.includes('.') ||
    address.split('::').length > 2
  ) {
    return undefined;
  }

  const hasCompression = address.includes('::');
  const [leftRaw = '', rightRaw = ''] = hasCompression
    ? address.split('::')
    : [address, ''];
  const left = leftRaw === '' ? [] : leftRaw.split(':');
  const right = rightRaw === '' ? [] : rightRaw.split(':');
  const groups = [...left, ...right];

  if (
    groups.length > 8 ||
    (!hasCompression && groups.length !== 8) ||
    groups.some((group) => !/^[0-9a-fA-F]{1,4}$/.test(group))
  ) {
    return undefined;
  }

  const expanded = [
    ...left,
    ...Array.from({ length: 8 - groups.length }, () => '0'),
    ...right,
  ];
  let value = 0n;
  for (const group of expanded) {
    value = (value << 16n) + BigInt(`0x${group}`);
  }
  return value;
}

function parseIpv6Cidr(cidr: string): Ipv6Cidr | undefined {
  const [address, rawPrefix, ...rest] = cidr.split('/');
  if (address === undefined || rawPrefix === undefined || rest.length > 0) {
    return undefined;
  }

  const parsedAddress = parseIpv6(address);
  const prefix = parseCidrPrefix(rawPrefix, 128);
  if (parsedAddress === undefined || prefix === undefined) {
    return undefined;
  }

  const hostBits = 128n - BigInt(prefix);
  const network = (parsedAddress >> hostBits) << hostBits;
  if (parsedAddress !== network) {
    return undefined;
  }

  return { address: parsedAddress, network, prefix };
}

function formatIpv6(value: bigint): string {
  const groups = Array.from({ length: 8 }, (_, index) =>
    Number((value >> BigInt((7 - index) * 16)) & 0xffffn).toString(16),
  );
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;

  for (let index = 0; index <= groups.length; index += 1) {
    if (groups[index] === '0') {
      if (runStart === -1) {
        runStart = index;
      }
    } else if (runStart !== -1) {
      const length = index - runStart;
      if (length > bestLength) {
        bestStart = runStart;
        bestLength = length;
      }
      runStart = -1;
    }
  }

  if (bestLength < 2) {
    return groups.join(':');
  }

  const before = groups.slice(0, bestStart).join(':');
  const after = groups.slice(bestStart + bestLength).join(':');
  return before === '' && after === ''
    ? '::'
    : before === ''
      ? `::${after}`
      : after === ''
        ? `${before}::`
        : `${before}::${after}`;
}

function addIssue(issues: ConfigIssue[], field: string, message: string): void {
  issues.push({ field, message });
}

function isCommercialRegion(region: string): boolean {
  return /^(?!cn-|us-gov-)[a-z]{2}-[a-z]+-\d+$/.test(region) && region !== '';
}

function isSafeHttpsUrl(value: string): boolean {
  if (value === '' || /[\r\n\t ]/.test(value)) {
    return false;
  }
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === '' &&
      url.hash === ''
    );
  } catch {
    return false;
  }
}

function isDnsHostname(value: string): boolean {
  if (value.length < 1 || value.length > 253) {
    return false;
  }
  return value
    .split('.')
    .every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label),
    );
}

export function loadVpnConfig(options: LoadVpnConfigOptions = {}): VpnConfig {
  const env = options.env ?? process.env;
  if (options.loadDotenv !== false) {
    loadDotenvFile({
      processEnv: env,
      override: false,
      quiet: true,
      ...(options.envFile === undefined ? {} : { path: options.envFile }),
    });
  }

  const issues: ConfigIssue[] = [];
  const awsRegion = environmentValue(env, 'AWS_REGION');
  const awsProfile = environmentValue(env, 'AWS_PROFILE');
  const stackName = environmentValue(env, 'VPN_STACK_NAME', defaults.stackName);
  const instanceType = environmentValue(
    env,
    'VPN_INSTANCE_TYPE',
    defaults.instanceType,
  );
  const rootVolumeGiBRaw = environmentValue(
    env,
    'VPN_ROOT_VOLUME_GIB',
    defaults.rootVolumeGiB,
  );
  const vpcCidr = environmentValue(env, 'VPN_VPC_CIDR', defaults.vpcCidr);
  const vpnIpv4Cidr = environmentValue(
    env,
    'VPN_TUNNEL_IPV4_CIDR',
    defaults.vpnIpv4Cidr,
  );
  const vpnIpv6Cidr = environmentValue(
    env,
    'VPN_TUNNEL_IPV6_CIDR',
    defaults.vpnIpv6Cidr,
  );
  const wireguardPortRaw = environmentValue(
    env,
    'VPN_WG_PORT',
    defaults.wireguardPort,
  );
  const wireguardMtuRaw = environmentValue(
    env,
    'VPN_MTU',
    defaults.wireguardMtu,
  );
  const keepaliveRaw = environmentValue(
    env,
    'VPN_PERSISTENT_KEEPALIVE_SECONDS',
    defaults.persistentKeepaliveSeconds,
  );
  const dnsRaw = environmentValue(env, 'VPN_DNS', defaults.dnsServers);
  const ingressCidr = environmentValue(
    env,
    'VPN_INGRESS_CIDR',
    defaults.ingressCidr,
  );
  const budgetEmail = environmentValue(env, 'VPN_BUDGET_ALERT_EMAIL');
  const budgetMonthlyUsdRaw = environmentValue(env, 'VPN_MONTHLY_BUDGET_USD');
  const ipv4CheckUrl = environmentValue(
    env,
    'VPN_IPV4_CHECK_URL',
    defaults.ipv4CheckUrl,
  );
  const dnsProbeHost = environmentValue(
    env,
    'VPN_DNS_PROBE_HOST',
    defaults.dnsProbeHost,
  );
  const ipv6CheckUrl = environmentValue(
    env,
    'VPN_IPV6_CHECK_URL',
    defaults.ipv6CheckUrl,
  );

  if (!isCommercialRegion(awsRegion)) {
    addIssue(
      issues,
      'AWS_REGION',
      'set a commercial AWS region such as us-east-1 (China and GovCloud are unsupported)',
    );
  }
  if (!instanceType.startsWith('t4g.')) {
    addIssue(
      issues,
      'VPN_INSTANCE_TYPE',
      'use an instance type beginning with t4g.',
    );
  }
  if (
    stackName === 'CDKToolkit' ||
    !/^[A-Za-z][A-Za-z0-9-]{0,127}$/.test(stackName)
  ) {
    addIssue(
      issues,
      'VPN_STACK_NAME',
      'use a non-CDKToolkit CloudFormation stack name beginning with a letter and containing only letters, numbers, or hyphens.',
    );
  }

  const rootVolumeGiB = parseInteger(rootVolumeGiBRaw);
  if (
    rootVolumeGiB === undefined ||
    rootVolumeGiB < 8 ||
    rootVolumeGiB > 16384
  ) {
    addIssue(
      issues,
      'VPN_ROOT_VOLUME_GIB',
      'use an integer from 8 to 16384 GiB.',
    );
  }

  const vpc = parseIpv4Cidr(vpcCidr);
  if (
    vpc === undefined ||
    !isPrivateIpv4(vpc) ||
    vpc.prefix < 16 ||
    vpc.prefix > 28
  ) {
    addIssue(
      issues,
      'VPN_VPC_CIDR',
      'use a private IPv4 CIDR with a prefix from /16 through /28.',
    );
  }

  const vpnIpv4 = parseIpv4Cidr(vpnIpv4Cidr);
  if (
    vpnIpv4 === undefined ||
    !isPrivateIpv4(vpnIpv4) ||
    vpnIpv4.prefix !== 24
  ) {
    addIssue(
      issues,
      'VPN_TUNNEL_IPV4_CIDR',
      'use a private IPv4 CIDR with a /24 prefix.',
    );
  }

  const vpnIpv6 = parseIpv6Cidr(vpnIpv6Cidr);
  if (
    vpnIpv6 === undefined ||
    vpnIpv6.prefix !== 64 ||
    vpnIpv6.address >> 121n !== 0b1111110n
  ) {
    addIssue(
      issues,
      'VPN_TUNNEL_IPV6_CIDR',
      'use a ULA IPv6 CIDR under fc00::/7 with a /64 prefix.',
    );
  }

  if (
    vpc !== undefined &&
    vpnIpv4 !== undefined &&
    isPrivateIpv4(vpc) &&
    isPrivateIpv4(vpnIpv4) &&
    vpc.prefix >= 16 &&
    vpc.prefix <= 28 &&
    vpnIpv4.prefix === 24 &&
    ipv4CidrsOverlap(vpc, vpnIpv4)
  ) {
    addIssue(
      issues,
      'VPN_VPC_CIDR',
      'choose a network that does not overlap VPN_TUNNEL_IPV4_CIDR.',
    );
  }

  const wireguardPort = parseInteger(wireguardPortRaw);
  if (
    wireguardPort === undefined ||
    wireguardPort < 1 ||
    wireguardPort > 65535
  ) {
    addIssue(issues, 'VPN_WG_PORT', 'use a UDP port from 1 to 65535.');
  }

  const wireguardMtu = parseInteger(wireguardMtuRaw);
  if (
    wireguardMtu === undefined ||
    wireguardMtu < 1280 ||
    wireguardMtu > 1500
  ) {
    addIssue(issues, 'VPN_MTU', 'use an MTU from 1280 to 1500.');
  }

  const persistentKeepaliveSeconds = parseInteger(keepaliveRaw);
  if (
    persistentKeepaliveSeconds === undefined ||
    persistentKeepaliveSeconds < 0 ||
    persistentKeepaliveSeconds > 65535
  ) {
    addIssue(
      issues,
      'VPN_PERSISTENT_KEEPALIVE_SECONDS',
      'use whole seconds from 0 to 65535.',
    );
  }

  const dnsServers = dnsRaw.split(',').map((server) => server.trim());
  if (
    dnsServers.length === 0 ||
    dnsServers.some((server) => parseIpv4(server) === undefined)
  ) {
    addIssue(
      issues,
      'VPN_DNS',
      'use a non-empty comma-separated list of IPv4 addresses.',
    );
  }

  if (parseIpv4Cidr(ingressCidr) === undefined) {
    addIssue(issues, 'VPN_INGRESS_CIDR', 'use one valid IPv4 CIDR.');
  }

  if (!isSafeHttpsUrl(ipv4CheckUrl)) {
    addIssue(
      issues,
      'VPN_IPV4_CHECK_URL',
      'use an HTTPS URL without credentials, whitespace, or a fragment.',
    );
  }
  if (!isDnsHostname(dnsProbeHost)) {
    addIssue(issues, 'VPN_DNS_PROBE_HOST', 'use one valid DNS hostname.');
  }
  if (!isSafeHttpsUrl(ipv6CheckUrl)) {
    addIssue(
      issues,
      'VPN_IPV6_CHECK_URL',
      'use an HTTPS URL without credentials, whitespace, or a fragment.',
    );
  }

  const budgetIsConfigured = budgetEmail !== '' || budgetMonthlyUsdRaw !== '';
  const budgetEmailIsValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(budgetEmail);
  const budgetMonthlyUsd = parsePositiveNumber(budgetMonthlyUsdRaw);
  if (budgetIsConfigured && budgetEmail === '') {
    addIssue(
      issues,
      'VPN_BUDGET_ALERT_EMAIL',
      'set VPN_BUDGET_ALERT_EMAIL as well, or leave both budget settings unset.',
    );
  } else if (budgetIsConfigured && !budgetEmailIsValid) {
    addIssue(
      issues,
      'VPN_BUDGET_ALERT_EMAIL',
      'use a valid notification email address.',
    );
  }
  if (budgetIsConfigured && budgetMonthlyUsdRaw === '') {
    addIssue(
      issues,
      'VPN_MONTHLY_BUDGET_USD',
      'set VPN_MONTHLY_BUDGET_USD as well, or leave both budget settings unset.',
    );
  } else if (
    budgetIsConfigured &&
    (budgetMonthlyUsd === undefined || budgetMonthlyUsd <= 0)
  ) {
    addIssue(
      issues,
      'VPN_MONTHLY_BUDGET_USD',
      'use a finite monthly USD amount greater than zero.',
    );
  }

  if (issues.length > 0) {
    throw new ConfigError(issues);
  }

  return {
    awsRegion,
    ...(awsProfile === '' ? {} : { awsProfile }),
    stackName,
    instanceType: instanceType as `t4g.${string}`,
    rootVolumeGiB: rootVolumeGiB as number,
    vpcCidr,
    wireguardPort: wireguardPort as number,
    vpnIpv4Cidr,
    vpnIpv6Cidr,
    wireguardMtu: wireguardMtu as number,
    persistentKeepaliveSeconds: persistentKeepaliveSeconds as number,
    dnsServers,
    ingressCidr,
    serverIpv4: formatIpv4((vpnIpv4 as Ipv4Cidr).network + 1),
    clientIpv4: formatIpv4((vpnIpv4 as Ipv4Cidr).network + 2),
    serverIpv6: formatIpv6((vpnIpv6 as Ipv6Cidr).network + 1n),
    clientIpv6: formatIpv6((vpnIpv6 as Ipv6Cidr).network + 2n),
    ipv4CheckUrl,
    dnsProbeHost,
    ipv6CheckUrl,
    ...(budgetIsConfigured
      ? {
          budget: {
            email: budgetEmail,
            monthlyUsd: budgetMonthlyUsd as number,
          },
        }
      : {}),
  };
}
