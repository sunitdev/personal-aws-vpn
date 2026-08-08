export interface ServerUserDataOptions {
  wireguardPort: number;
  wireguardMtu: number;
  vpnIpv4Cidr: string;
  vpnIpv6Cidr: string;
  serverIpv4: string;
  serverIpv6: string;
  clientIpv4: string;
  clientIpv6: string;
  clientPublicKey: string;
}

const wireGuardPublicKeyPattern = /^[A-Za-z0-9+/]{43}=$/;

function invalid(field: keyof ServerUserDataOptions, message: string): never {
  throw new Error(`${field} ${message}`);
}

function parseIpv4Address(
  field: keyof ServerUserDataOptions,
  address: string,
): number {
  const octets = address.split('.');
  if (
    octets.length !== 4 ||
    octets.some((octet) => !/^(0|[1-9]\d{0,2})$/.test(octet))
  ) {
    invalid(field, 'must be a canonical IPv4 address');
  }

  let value = 0;
  for (const octet of octets) {
    const parsed = Number(octet);
    if (parsed > 255) {
      invalid(field, 'must be a canonical IPv4 address');
    }
    value = value * 256 + parsed;
  }
  return value;
}

function parseIpv6Address(
  field: keyof ServerUserDataOptions,
  address: string,
): bigint {
  if (
    address === '' ||
    !/^[0-9a-fA-F:]+$/.test(address) ||
    address.split('::').length > 2
  ) {
    invalid(field, 'must be an IPv6 address');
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
    invalid(field, 'must be an IPv6 address');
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

function parseIpv4Network(cidr: string): number {
  const [address, prefix, ...rest] = cidr.split('/');
  if (address === undefined || prefix !== '24' || rest.length > 0) {
    invalid('vpnIpv4Cidr', 'must be a canonical private IPv4 /24 network');
  }

  const network = parseIpv4Address('vpnIpv4Cidr', address);
  if (network % 256 !== 0) {
    invalid('vpnIpv4Cidr', 'must be a canonical private IPv4 /24 network');
  }
  const firstOctet = Math.floor(network / 2 ** 24);
  const secondOctet = Math.floor((network % 2 ** 24) / 2 ** 16);
  if (
    firstOctet !== 10 &&
    !(firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) &&
    !(firstOctet === 192 && secondOctet === 168)
  ) {
    invalid('vpnIpv4Cidr', 'must be a canonical private IPv4 /24 network');
  }
  return network;
}

function parseIpv6Network(cidr: string): bigint {
  const [address, prefix, ...rest] = cidr.split('/');
  if (address === undefined || prefix !== '64' || rest.length > 0) {
    invalid('vpnIpv6Cidr', 'must be a canonical ULA IPv6 /64 network');
  }

  const network = parseIpv6Address('vpnIpv6Cidr', address);
  if ((network & ((1n << 64n) - 1n)) !== 0n || network >> 121n !== 126n) {
    invalid('vpnIpv6Cidr', 'must be a canonical ULA IPv6 /64 network');
  }
  return network;
}

function validateOptions(options: ServerUserDataOptions): void {
  if (
    !Number.isInteger(options.wireguardPort) ||
    options.wireguardPort < 1 ||
    options.wireguardPort > 65535
  ) {
    invalid('wireguardPort', 'must be an integer from 1 to 65535');
  }
  if (
    !Number.isInteger(options.wireguardMtu) ||
    options.wireguardMtu < 1280 ||
    options.wireguardMtu > 1500
  ) {
    invalid('wireguardMtu', 'must be an integer from 1280 to 1500');
  }

  const ipv4Network = parseIpv4Network(options.vpnIpv4Cidr);
  const ipv6Network = parseIpv6Network(options.vpnIpv6Cidr);
  const serverIpv4 = parseIpv4Address('serverIpv4', options.serverIpv4);
  const clientIpv4 = parseIpv4Address('clientIpv4', options.clientIpv4);
  const serverIpv6 = parseIpv6Address('serverIpv6', options.serverIpv6);
  const clientIpv6 = parseIpv6Address('clientIpv6', options.clientIpv6);

  if (Math.floor(serverIpv4 / 256) * 256 !== ipv4Network) {
    invalid('serverIpv4', 'must belong to vpnIpv4Cidr');
  }
  if (Math.floor(clientIpv4 / 256) * 256 !== ipv4Network) {
    invalid('clientIpv4', 'must belong to vpnIpv4Cidr');
  }
  if ((serverIpv6 >> 64n) << 64n !== ipv6Network) {
    invalid('serverIpv6', 'must belong to vpnIpv6Cidr');
  }
  if ((clientIpv6 >> 64n) << 64n !== ipv6Network) {
    invalid('clientIpv6', 'must belong to vpnIpv6Cidr');
  }

  if (!wireGuardPublicKeyPattern.test(options.clientPublicKey)) {
    invalid('clientPublicKey', 'must be a WireGuard public key');
  }
}

export function renderServerUserData(options: ServerUserDataOptions): string {
  validateOptions(options);

  return `#!/bin/bash
set -euo pipefail

bootstrap_swap=/var/tmp/personal-vpn-bootstrap.swap
cleanup_bootstrap_swap() {
  if swapon --show=NAME --noheadings | grep -Fqx "$bootstrap_swap"; then
    swapoff "$bootstrap_swap" 2>/dev/null || return 0
  fi
  rm -f -- "$bootstrap_swap"
}
trap cleanup_bootstrap_swap EXIT
if ! swapon --show=NAME --noheadings | grep -Fqx "$bootstrap_swap"; then
  rm -f -- "$bootstrap_swap"
  fallocate -l 1G "$bootstrap_swap"
  chmod 0600 "$bootstrap_swap"
  mkswap "$bootstrap_swap"
  swapon "$bootstrap_swap"
fi

dnf install -y wireguard-tools iptables-nft
cleanup_bootstrap_swap
trap - EXIT
systemctl enable --now amazon-ssm-agent

cat > /etc/sysctl.d/99-wireguard.conf <<'SYSCTL'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
SYSCTL
sysctl --system

install -d -m 0700 /etc/wireguard
if [[ ! -s /etc/wireguard/server.key ]]; then
  umask 077
  wg genkey > /etc/wireguard/server.key
fi
chmod 0600 /etc/wireguard/server.key
wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub
chmod 0600 /etc/wireguard/server.pub

cat > /usr/local/sbin/configure-wireguard-firewall <<'FIREWALL'
#!/bin/bash
set -euo pipefail

outbound_interface="$(ip -4 route show default | awk 'NR == 1 { print $5 }')"
if [[ -z "$outbound_interface" ]]; then
  echo "Unable to determine the default IPv4 interface" >&2
  exit 1
fi

iptables -n -L PERSONAL_VPN_FORWARD >/dev/null 2>&1 || iptables -N PERSONAL_VPN_FORWARD
iptables -F PERSONAL_VPN_FORWARD
iptables -A PERSONAL_VPN_FORWARD -i wg0 -o "$outbound_interface" -j ACCEPT
iptables -A PERSONAL_VPN_FORWARD -i "$outbound_interface" -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
while iptables -C FORWARD -j PERSONAL_VPN_FORWARD 2>/dev/null; do
  iptables -D FORWARD -j PERSONAL_VPN_FORWARD
done
iptables -I FORWARD 1 -j PERSONAL_VPN_FORWARD

iptables -t nat -n -L PERSONAL_VPN_NAT >/dev/null 2>&1 || iptables -t nat -N PERSONAL_VPN_NAT
iptables -t nat -F PERSONAL_VPN_NAT
iptables -t nat -A PERSONAL_VPN_NAT -s ${options.vpnIpv4Cidr} -o "$outbound_interface" -j MASQUERADE
while iptables -t nat -C POSTROUTING -j PERSONAL_VPN_NAT 2>/dev/null; do
  iptables -t nat -D POSTROUTING -j PERSONAL_VPN_NAT
done
iptables -t nat -I POSTROUTING 1 -j PERSONAL_VPN_NAT

ip6tables -n -L PERSONAL_VPN6_FORWARD >/dev/null 2>&1 || ip6tables -N PERSONAL_VPN6_FORWARD
ip6tables -F PERSONAL_VPN6_FORWARD
ip6tables -A PERSONAL_VPN6_FORWARD -i wg0 -j REJECT
while ip6tables -C FORWARD -j PERSONAL_VPN6_FORWARD 2>/dev/null; do
  ip6tables -D FORWARD -j PERSONAL_VPN6_FORWARD
done
ip6tables -I FORWARD 1 -j PERSONAL_VPN6_FORWARD
FIREWALL
chmod 0755 /usr/local/sbin/configure-wireguard-firewall

wg_config="$(mktemp /etc/wireguard/wg0.conf.XXXXXX)"
chmod 0600 "$wg_config"
{
  printf '[Interface]\\n'
  printf 'PrivateKey = %s\\n' "$(cat /etc/wireguard/server.key)"
  cat <<'WG_CONFIG'
Address = ${options.serverIpv4}/24, ${options.serverIpv6}/64
ListenPort = ${options.wireguardPort}
MTU = ${options.wireguardMtu}
PostUp = /usr/local/sbin/configure-wireguard-firewall

[Peer]
PublicKey = ${options.clientPublicKey}
AllowedIPs = ${options.clientIpv4}/32, ${options.clientIpv6}/128
WG_CONFIG
} > "$wg_config"
mv -f "$wg_config" /etc/wireguard/wg0.conf

systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0
`;
}
