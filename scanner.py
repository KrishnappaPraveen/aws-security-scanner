"""AWS security group checker (version 0.1).

Reads security group data in the same format that
`aws ec2 describe-security-groups` returns, and flags rules that
open sensitive ports to the entire internet.

Usage:
    python scanner.py sample_data/security_groups.json
"""

import json
import sys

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
                        "group_id": group["GroupId"],
                        "group_name": group.get("GroupName", ""),
                        "port": port,
                        "service": service,
                        "source": ", ".join(open_sources),
                        "severity": "HIGH",
                    })
    return findings


def main():
    if len(sys.argv) != 2:
        print("Usage: python scanner.py <security_groups.json>")
        sys.exit(1)

    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)

    findings = scan_security_groups(data)

    if not findings:
        print("No security groups expose sensitive ports to the internet.")
        return

    print(f"Found {len(findings)} issue(s):\n")
    for item in findings:
        print(
            f"[{item['severity']}] {item['group_id']} ({item['group_name']}): "
            f"{item['service']} port {item['port']} open to {item['source']}"
        )


if __name__ == "__main__":
    main()
