# AWS Security Scanner

A Python tool that audits an AWS account for common security misconfigurations, the same issues I reviewed with enterprise customers as an AWS Technical Account Manager.

> **Status:** early development (v0.1). It currently checks security groups from a sample file. Live AWS scanning with boto3 is next.

## What it checks

| Check | Status |
|---|---|
| Security groups exposing SSH, RDP, MySQL, or PostgreSQL to the internet (IPv4 and IPv6) | ✅ Done |
| Public S3 buckets | Planned |
| IAM users without MFA | Planned |
| Access keys older than 90 days | Planned |
| Unencrypted EBS volumes | Planned |
| CloudTrail disabled | Planned |

## Run it

Requires Python 3.10+. No AWS account needed yet.

```bash
python scanner.py sample_data/security_groups.json
```

Example output:

```text
Found 6 issue(s):

[HIGH] sg-0a1b2c3d4e5f00001 (web-server): SSH port 22 open to 0.0.0.0/0
[HIGH] sg-0a1b2c3d4e5f00002 (windows-jumpbox): RDP port 3389 open to ::/0
[HIGH] sg-0a1b2c3d4e5f00004 (temp-debug): SSH port 22 open to 0.0.0.0/0
...
```

The sample file uses the same format as `aws ec2 describe-security-groups`, so you can also run it against a file exported from a real account.

## Why these ports matter

Exposing remote-access ports (SSH 22, RDP 3389) or database ports to `0.0.0.0/0` invites brute-force attacks and is flagged by the CIS AWS Foundations Benchmark. Port 443 open to the world is expected for a web server, so the scanner ignores it.

## Roadmap

1. Live scanning with boto3 (read-only IAM permissions)
2. More checks (S3, IAM, EBS, CloudTrail)
3. HTML report
4. Tests with pytest and GitHub Actions
5. AI-assisted risk ranking and remediation (separate project)
