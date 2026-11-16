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

## Why build this when Security Hub exists?

AWS Security Hub, Trusted Advisor, and open-source tools like Prowler already run hundreds of these checks, and in production you should use them. This project isn't meant to replace them. I built it to:

- **Understand the detection logic myself.** As a TAM, I reviewed these findings with customers. Writing the checks by hand shows *why* a finding fires and where the edge cases are. For example, an "all traffic" rule (protocol `-1`) or an IPv6 `::/0` range exposes SSH just as much as an explicit port 22 rule does.
- **Build the foundation for the harder problem.** Scanners *find* issues. They don't decide which 10 of 400 findings matter most for a specific company, explain them to executives, or write the fix. My next project, an AI security assistant, does that on top of findings from Security Hub, Prowler, or this scanner.

## How I built this

I built this with [Claude Code](https://claude.com/claude-code) as an AI pair programmer, and commits it contributed to say so. I chose which checks to build from my experience running security reviews as an AWS TAM, set the scope, and tested the results against sample data with known answers. I reviewed every line and can explain the design trade-offs.

## Roadmap

1. Live scanning with boto3 (read-only IAM permissions)
2. More checks: public S3 buckets, IAM users without MFA, old access keys, CloudTrail disabled
3. Simple HTML report
4. Tests with pytest and GitHub Actions
5. AI-assisted risk ranking and remediation (separate project)
