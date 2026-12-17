"""Tests for the public S3 bucket check.

These describe what scan_s3_buckets() should do. They fail until the
function is written. Run them with:  pytest tests/test_s3.py -v
"""

import json
from pathlib import Path

from scanner import scan_s3_buckets

SAMPLE = Path(__file__).parent.parent / "sample_data" / "s3_buckets.json"

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def make_bucket(name="test-bucket", block=None, policy_public=False, grant_uri=None):
    """Build a minimal S3 data structure with one bucket."""
    grants = []
    if grant_uri:
        grants.append({"Grantee": {"Type": "Group", "URI": grant_uri}, "Permission": "READ"})
    return {"Buckets": [{
        "Name": name,
        "PublicAccessBlock": block,
        "PolicyStatus": {"IsPublic": policy_public},
        "Grants": grants,
    }]}


def test_sample_file_finds_expected_buckets():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    names = sorted(f["resource"] for f in scan_s3_buckets(data))
    assert names == ["company-website-assets", "marketing-share", "old-backups-2019"]


def test_finding_has_expected_fields():
    finding = scan_s3_buckets(make_bucket(policy_public=True))[0]
    assert finding["check"] == "s3_public_bucket"
    assert finding["resource"] == "test-bucket"
    assert finding["severity"] == "HIGH"
    assert "policy" in finding["message"]


def test_private_bucket_is_ignored():
    assert scan_s3_buckets(make_bucket()) == []


def test_public_policy_is_flagged():
    assert len(scan_s3_buckets(make_bucket(policy_public=True))) == 1


def test_all_users_acl_is_flagged():
    findings = scan_s3_buckets(make_bucket(grant_uri=ALL_USERS))
    assert len(findings) == 1
    assert "ACL" in findings[0]["message"]


def test_authenticated_users_acl_is_flagged():
    # "AuthenticatedUsers" means ANY AWS account, so it is still public.
    assert len(scan_s3_buckets(make_bucket(grant_uri=AUTH_USERS))) == 1


def test_ignore_public_acls_suppresses_acl_finding():
    block = {**FULL_BLOCK, "IgnorePublicAcls": True, "RestrictPublicBuckets": False}
    assert scan_s3_buckets(make_bucket(block=block, grant_uri=ALL_USERS)) == []


def test_restrict_public_buckets_suppresses_policy_finding():
    block = {**FULL_BLOCK, "RestrictPublicBuckets": True, "IgnorePublicAcls": False}
    assert scan_s3_buckets(make_bucket(block=block, policy_public=True)) == []


def test_block_public_policy_alone_does_not_suppress():
    # BlockPublicPolicy only stops NEW public policies from being added.
    # A public policy that already exists still works.
    block = {key: False for key in FULL_BLOCK} | {"BlockPublicPolicy": True}
    assert len(scan_s3_buckets(make_bucket(block=block, policy_public=True))) == 1


def test_public_both_ways_gives_two_findings():
    findings = scan_s3_buckets(make_bucket(policy_public=True, grant_uri=ALL_USERS))
    assert len(findings) == 2


def test_full_block_suppresses_everything():
    data = make_bucket(block=FULL_BLOCK, policy_public=True, grant_uri=ALL_USERS)
    assert scan_s3_buckets(data) == []
