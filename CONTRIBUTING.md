# Contributing

Thank you for helping improve Personal AWS VPN. Changes should preserve its single-Mac, single-region design, least-privilege posture, explicit lifecycle, and key-secrecy guarantees.

## Development setup

Use Node.js 22 and pnpm 11.9.0:

```sh
make init
make check
```

`make check` verifies formatting, lint, strict TypeScript, Vitest, and offline CDK synthesis. Tests and CI must not use AWS credentials, contact a live AWS account, deploy infrastructure, or invoke privileged WireGuard networking. Use dependency-injected fakes for AWS, subprocess, filesystem, clock, DNS, and HTTP behavior.

Implement behavior test-first and keep each change focused. Lifecycle operations must remain idempotent and bounded. Commands must use argument arrays rather than shell interpolation. Never log or return private key material, include it in errors/snapshots, or send it through CloudFormation, SSM, command arguments, or test fixtures.

Before opening a pull request:

```sh
pnpm install --frozen-lockfile
pnpm run build
pnpm run check
```

Describe user-visible behavior, test coverage, cost/security implications, and any documentation or configuration changes. Do not include `.env`, `.state`, `cdk.out`, AWS account identifiers, public IPs tied to a user, or credentials in commits, issues, logs, or screenshots.

## Infrastructure changes

CDK changes need assertion tests for intended resources and the continued absence of SSH, TCP ingress, Elastic IPs, NAT Gateways, load balancers, VPC Flow Logs, and CloudWatch Logs unless the project design is explicitly revised. Preserve IMDSv2, encrypted storage, exact-instance targeting, and SSM-only management.

Do not run live acceptance against a contributor's AWS account as part of routine review. If an authorized maintainer elects to run it, use the sequence in the README, verify the target identity before approval, document the result without sensitive data, and tear down the VPN stack afterward.

For a suspected vulnerability, do not open a public issue; follow [SECURITY.md](SECURITY.md).
