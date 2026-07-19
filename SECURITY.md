# Security Policy

## Reporting a vulnerability

Do not disclose a suspected vulnerability in a public issue, pull request, discussion, log, or screenshot. Use GitHub's private vulnerability reporting for this repository when available. If it is unavailable, contact the repository owner privately through the contact method listed on their GitHub profile and ask for a secure reporting channel; do not include exploit details or secrets in the initial message.

Include the affected revision, impact, prerequisites, and minimal reproduction steps. Redact AWS account IDs, caller ARNs, IP addresses tied to a person, `.env`, `.state`, WireGuard configurations, and all credentials or key material. Never send a private WireGuard key. If exposure may be active, disconnect the VPN, stop the instance, rotate affected credentials/keys, and follow the AWS account's incident-response process.

Maintainers should acknowledge a private report, validate it without deploying to a reporter's account, coordinate remediation and disclosure, and credit the reporter if requested. No response or resolution timeline is guaranteed for this personal open-source project.

## Supported versions

Security fixes are provided for the current default branch. Older commits, forks, modified deployments, and end-of-life dependencies are not supported.

## Security boundaries

This project protects WireGuard private keys by keeping the client key local and the server key on encrypted EBS. It does not make traffic anonymous, secure a compromised Mac or AWS account, replace AWS billing controls, or guarantee that a cloud IP will appear in a particular location. Users remain responsible for AWS credential security, least-privilege access, dependency updates, trusted DNS/probe endpoints, local state backups, and prompt teardown of unused infrastructure.
