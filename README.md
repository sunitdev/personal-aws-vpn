# Personal AWS VPN

Personal AWS VPN deploys a single-client WireGuard VPN to one commercial AWS region. It uses a small ARM64 Amazon Linux 2023 EC2 instance in a minimal public VPC and manages the instance through AWS Systems Manager (SSM), without SSH.

The Mac receives a full IPv4 tunnel. IPv6 is captured by the WireGuard profile and rejected by the server to prevent an IPv6 leak. This project is intended for one Mac and one AWS account/region configuration; it is not a multi-user VPN service.

## Prerequisites

- macOS with administrator access for `sudo wg-quick`.
- Node.js 22 and pnpm 11.9.0.
- WireGuard tools (`wg` and `wg-quick`), for example from Homebrew's `wireguard-tools` package.
- AWS CLI credentials for the target account and commercial region. China and GovCloud regions are not supported.
- AWS CDK bootstrap resources in the target account/region, or permission for `make setup` to create them.

The AWS identity needs `sts:GetCallerIdentity`, EC2 describe/start/stop access, SSM managed-instance and command access, and permission to deploy/destroy the CloudFormation stack. Initial bootstrap/deployment also needs permission to create the stack's VPC, EC2, IAM role/instance profile, security group, and optional AWS Budget, as well as permission to use the CDK bootstrap roles and asset resources. Follow your organization's least-privilege policy; do not use credentials from an account you do not intend to modify.

`make setup` prints the resolved account, caller ARN, region, and stack name before deployment. Review those values and the CDK security-change approval carefully. The stack creates an EC2 role with the AWS-managed `AmazonSSMManagedInstanceCore` policy.

## Configure

```sh
cp .env.example .env
```

Set `AWS_REGION` in `.env`; all other values have defaults. Keep `.env` private.

| Variable                           | Default                         | Purpose                                                                                                    |
| ---------------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `AWS_REGION`                       | required                        | Fixed commercial AWS deployment region.                                                                    |
| `AWS_PROFILE`                      | current AWS credential chain    | Optional named AWS profile.                                                                                |
| `VPN_STACK_NAME`                   | `personal-vpn`                  | Exact CloudFormation stack name.                                                                           |
| `VPN_INSTANCE_TYPE`                | `t4g.nano`                      | ARM64 burstable instance type offered in the region.                                                       |
| `VPN_ROOT_VOLUME_GIB`              | `8`                             | Encrypted gp3 root volume size.                                                                            |
| `VPN_VPC_CIDR`                     | `10.0.0.0/28`                   | Private VPC CIDR; must not overlap the tunnel.                                                             |
| `VPN_TUNNEL_IPV4_CIDR`             | `10.8.0.0/24`                   | Private WireGuard IPv4 network.                                                                            |
| `VPN_TUNNEL_IPV6_CIDR`             | `fd42:42:42::/64`               | ULA IPv6 leak-sink network.                                                                                |
| `VPN_WG_PORT`                      | `51820`                         | WireGuard UDP port.                                                                                        |
| `VPN_MTU`                          | `1380`                          | Client and server tunnel MTU.                                                                              |
| `VPN_PERSISTENT_KEEPALIVE_SECONDS` | `25`                            | Client keepalive interval; `0` disables it.                                                                |
| `VPN_DNS`                          | `1.1.1.1,1.0.0.1`               | Comma-separated IPv4 DNS resolvers used through the tunnel.                                                |
| `VPN_INGRESS_CIDR`                 | `0.0.0.0/0`                     | IPv4 CIDR permitted to reach the WireGuard UDP port. Narrow this when the client's source range is stable. |
| `VPN_MONTHLY_BUDGET_USD`           | unset                           | Positive monthly budget amount; must be paired with an email.                                              |
| `VPN_BUDGET_ALERT_EMAIL`           | unset                           | Budget notification recipient; must be paired with an amount.                                              |
| `VPN_IPV4_CHECK_URL`               | `https://checkip.amazonaws.com` | HTTPS IPv4 egress verification endpoint.                                                                   |
| `VPN_DNS_PROBE_HOST`               | `example.com`                   | Hostname used to verify DNS resolution.                                                                    |
| `VPN_IPV6_CHECK_URL`               | `https://api6.ipify.org`        | HTTPS endpoint that must be unreachable over IPv6.                                                         |

The three probe settings are lifecycle verification inputs and must remain HTTPS URLs where applicable. Use endpoints you trust: requests disclose the VPN's public IP and normal HTTP metadata to their operators.

## Use

Install the locked dependencies and run local checks:

```sh
make init
make check
```

Lifecycle commands are state-aware and target the exact stack outputs and instance ID, not tag searches:

```sh
make setup       # bootstrap/deploy, configure the peer, write a profile, then stop EC2
make up          # start EC2, refresh the profile, connect, and verify
make status      # report stack, instance, SSM, profile, tunnel, and handshake state
make down        # disconnect locally, then stop EC2
```

`make up` performs `start -> profile -> connect -> verify`. Verification requires a recent WireGuard handshake, working DNS, IPv4 egress matching the instance's current public IP, and a failed IPv6-only request. If verification fails, the Mac is disconnected but EC2 remains running for diagnosis.

`make down` performs `disconnect -> stop` and is safe to repeat. Lower-level commands are available for recovery: `make start`, `make profile`, `make connect`, `make verify`, `make disconnect`, and `make stop`. `make reset-keys` transactionally rotates the client key and restores the previous working pair if rotation fails.

The generated private key and `wg0.conf` remain under `.state/` with restrictive permissions. Private keys are never passed through CloudFormation or SSM. Do not publish, back up to an untrusted service, or paste `.state` contents into an issue.

### Exit codes

- `0`: success.
- `1`: operational or tunnel-verification failure.
- `2`: invalid usage, invalid configuration, or failed/cancelled confirmation.

## Teardown

```sh
make teardown
```

Teardown requires entering the exact configured stack name. For noninteractive use, pass the exact value directly to the CLI; with the default configuration:

```sh
node --import tsx src/cli.ts teardown --confirm personal-vpn
```

The command disconnects and stops the exact VPN instance, then destroys only the configured VPN stack. It refuses to target `CDKToolkit`. It preserves `.env`, `.state`, local keys/profiles, and the account's CDK bootstrap stack. Deleting local state is a separate, manual decision.

## Cost and budget caveats

AWS pricing varies by region and changes over time. Check the current AWS pricing pages before deployment. Expected charge categories include EC2 while the instance runs, the encrypted gp3 volume while the stack exists (including while EC2 is stopped), public IPv4 usage, and internet data transfer. CDK bootstrap storage or other account activity may add charges.

The optional budget sends email at 80% actual and 100% forecast usage. It is an account-level monthly cost budget with no resource filter, so unrelated AWS spend can trigger it. A budget is an alert, not a spending cap, and notifications may be delayed. Teardown is the only project command that removes the stack's persistent billable resources.

## Troubleshooting

- **Wrong account or region:** run `aws sts get-caller-identity` and `aws configure get region --profile <profile>`, then confirm the identity printed by `make setup` before approving deployment.
- **`wg` or `wg-quick` missing:** install `wireguard-tools` and ensure both commands are on `PATH`.
- **Instance type unavailable:** select a `t4g.*` type offered in the configured region.
- **SSM never becomes ready:** check the instance state, outbound internet route, instance profile, and SSM service health. Run `make status`; leave the instance running while investigating.
- **Handshake or egress verification fails:** run `make status`, confirm UDP ingress allows the Mac's current source IP, check the endpoint/profile refresh, and retry `make verify`. A failed verify disconnects locally but deliberately does not stop EC2.
- **DNS fails only through the tunnel:** verify every `VPN_DNS` address is reachable over IPv4 and try a trusted alternate resolver.
- **IPv6 verification unexpectedly succeeds:** disconnect immediately with `make disconnect`; the leak-sink behavior is not working as intended.
- **Endpoint changed:** public IPv4 is ephemeral. Run `make profile` after the instance starts, or use `make up`, which refreshes it automatically.
- **Unexpected charges:** run `make down` to stop compute, then `make teardown` to remove persistent stack resources. Confirm deletion in CloudFormation and inspect AWS Billing.

## Privacy, location, and responsible use

This VPN moves trust from the local network/ISP to AWS, the selected DNS resolvers, and the services contacted. It does not provide anonymity. AWS and destinations can observe metadata, and applications may still reveal identity through accounts, cookies, telemetry, or device fingerprinting. The apparent network location is the selected AWS region, but geolocation databases can be inaccurate and services may identify or block cloud-provider addresses.

Use the project only with accounts, networks, and traffic you are authorized to use. Follow AWS terms, local law, workplace rules, and destination-service terms. Do not use it to evade access controls, conceal abuse, or offer an unsupported shared VPN service.

## Pending live acceptance

CI has no AWS credentials, and `make check` is designed to run offline; neither deploys. A maintainer with explicit authorization must perform live acceptance on a test Mac and AWS account. The following sequence creates billable resources and ends by deleting the VPN stack:

```sh
aws sts get-caller-identity
make setup
make up
make status
curl --fail --silent --show-error -4 https://checkip.amazonaws.com
dig +short example.com
! curl --fail --silent --show-error -6 --connect-timeout 10 https://api6.ipify.org
sudo wg show all latest-handshakes
make down
make up
make status
make down
make teardown
```

During `make setup`, verify the printed account, ARN, region, and stack name before approving CDK security changes. During `make teardown`, enter that exact stack name. Record whether IPv4 matches the EC2 public IP, DNS resolves, IPv6 fails, the handshake timestamp is current, restart succeeds with a refreshed endpoint, and the VPN stack is deleted while `CDKToolkit` and `.state` remain.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for development expectations. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The project is licensed under the [MIT License](LICENSE).
