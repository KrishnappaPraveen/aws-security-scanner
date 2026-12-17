"""AWS security posture scanner (version 0.2).

Reads AWS data exported with the AWS CLI and flags common security
misconfigurations. Each input file is routed to the right check by
its top-level key:

    "SecurityGroups"  -> security groups open to the internet
    "Buckets"         -> public S3 buckets

Usage:
    python scanner.py sample_data/security_groups.json
    python scanner.py sample_data/security_groups.json sample_data/s3_buckets.json
    python scanner.py --json sample_data/s3_buckets.json
"""

import argparse
import json
import sys

# --- Security groups -------------------------------------------------------

# Ports that should almost never be open to the whole internet.
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
}

OPEN_TO_WORLD = {"0.0.0.0/0", "::/0"}


def rule_covers_port(rule, port):
    """Return True if a security group rule allows traffic on `port`."""
    # Protocol "-1" means "all traffic", so every port is open.
    if rule.get("IpProtocol") == "-1":
        return True
    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return from_port <= port <= to_port


def find_open_sources(rule):
    """Return the internet-wide CIDR ranges (IPv4 and IPv6) in a rule."""
    sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
    sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
    return [s for s in sources if s in OPEN_TO_WORLD]


def scan_security_groups(data):
    """Return a list of findings, one per risky port in each security group."""
    findings = []
    for group in data.get("SecurityGroups", []):
        for rule in group.get("IpPermissions", []):
            open_sources = find_open_sources(rule)
            if not open_sources:
                continue
            for port, service in SENSITIVE_PORTS.items():
                if rule_covers_port(rule, port):
                    findings.append({
                        "check": "sg_open_to_internet",
                        "resource": group["GroupId"],
                        "group_name": group.get("GroupName", ""),
                        "port": port,
                        "service": service,
                        "source": ", ".join(open_sources),
                        "severity": "HIGH",
                        "message": (
                            f"{service} port {port} open to "
                            f"{', '.join(open_sources)}"
                        ),
                    })
    return findings


# --- S3 buckets ------------------------------------------------------------

# ACL grantee groups that make a bucket public.
#   AllUsers           = anyone on the internet, no login needed
#   AuthenticatedUsers = anyone with ANY AWS account (not just yours)
PUBLIC_GRANTEE_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def scan_s3_buckets(data):
    findings = []
    for bucket in data.get("Buckets", []):
        name = bucket["Name"]
        block = bucket.get("PublicAccessBlock") or {}   # None becomes {} so .get() works

        # Check 1: public through the bucket policy
        policy_status = bucket.get("PolicyStatus") or {}
        if policy_status.get("IsPublic") and not block.get("RestrictPublicBuckets"):
            findings.append({
                "check": "s3_public_bucket",
                "resource": name,
                "severity": "HIGH",
                "message": "public through its bucket policy",
            })

        # Check 2: public through the ACL
        grants = bucket.get("Grants") or []
        has_public_grant = any(
            (grant.get("Grantee") or {}).get("URI") in PUBLIC_GRANTEE_URIS
            for grant in grants
        )
        if has_public_grant and not block.get("IgnorePublicAcls"):
            findings.append({
                "check": "s3_public_bucket",
                "resource": name,
                "severity": "HIGH",
                "message": "public through its ACL",
            })

    return findings


# --- Command line ----------------------------------------------------------

# Top-level key in the input file -> the check that handles it.
CHECKS = {
    "SecurityGroups": scan_security_groups,
    "Buckets": scan_s3_buckets,
}


def scan_file(path):
    """Load one JSON file and run whichever check matches its contents."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for key, check in CHECKS.items():
        if key in data:
            return check(data)
    raise ValueError(
        f"{path}: no known data found (expected one of: {', '.join(CHECKS)})"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan exported AWS data for security misconfigurations."
    )
    parser.add_argument("files", nargs="+", help="JSON files exported from the AWS CLI")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)

    findings = []
    for path in args.files:
        try:
            findings += scan_file(path)
        except (OSError, ValueError) as err:
            print(f"Error: {err}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No issues found.")
    else:
        print(f"Found {len(findings)} issue(s):\n")
        for item in findings:
            label = item["resource"]
            if item.get("group_name"):
                label += f" ({item['group_name']})"
            print(f"[{item['severity']}] {label}: {item['message']}")

    # Exit code 1 when issues are found, so CI pipelines can fail on it.
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
