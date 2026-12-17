"""Tests for the security group check."""

import json
from pathlib import Path

from scanner import rule_covers_port, scan_security_groups

SAMPLE = Path(__file__).parent.parent / "sample_data" / "security_groups.json"


def load_sample():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def make_group(rule, group_id="sg-test"):
    """Build a minimal security group data structure with one rule."""
    return {"SecurityGroups": [{"GroupId": group_id, "IpPermissions": [rule]}]}


def test_sample_file_finds_expected_issues():
    findings = scan_security_groups(load_sample())
    found = {(f["resource"], f["port"]) for f in findings}
    assert ("sg-0a1b2c3d4e5f00001", 22) in found     # SSH to 0.0.0.0/0
    assert ("sg-0a1b2c3d4e5f00002", 3389) in found   # RDP to ::/0
    # The "all traffic" group exposes every sensitive port.
    for port in (22, 3389, 3306, 5432):
        assert ("sg-0a1b2c3d4e5f00004", port) in found
    assert len(findings) == 6


def test_https_open_to_world_is_ignored():
    rule = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    assert scan_security_groups(make_group(rule)) == []


def test_private_cidr_is_ignored():
    rule = {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
            "IpRanges": [{"CidrIp": "10.0.1.0/24"}]}
    assert scan_security_groups(make_group(rule)) == []


def test_ipv6_open_to_world_is_flagged():
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
    findings = scan_security_groups(make_group(rule))
    assert len(findings) == 1
    assert findings[0]["source"] == "::/0"


def test_port_range_covering_ssh_is_flagged():
    # A range like 20-25 still includes port 22.
    rule = {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    findings = scan_security_groups(make_group(rule))
    assert [f["port"] for f in findings] == [22]


def test_rule_covers_port():
    assert rule_covers_port({"IpProtocol": "-1"}, 22)
    assert rule_covers_port({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}, 22)
    assert not rule_covers_port({"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80}, 22)
    # ICMP rules have no ports at all.
    assert not rule_covers_port({"IpProtocol": "icmp"}, 22)
