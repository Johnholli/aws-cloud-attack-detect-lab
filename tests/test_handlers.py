"""Offline unit tests for the remediation logic. No AWS account or credentials needed.

Run: pip install boto3 pytest && pytest -q
"""
import importlib.util
import json
import os
from pathlib import Path
from unittest import mock

import pytest

os.environ.setdefault("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:test")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("PROTECTED_PRINCIPALS", "lab-admin")

ROOT = Path(__file__).resolve().parents[1] / "lambda"
ACCOUNT = "111122223333"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / name / "handler.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s3_lockdown = load("s3_lockdown")
iam_quarantine = load("iam_quarantine")
reenable_cloudtrail = load("reenable_cloudtrail")


def ct_event(source, name, params, user="attacker", response=None, account=ACCOUNT):
    return {
        "account": account,
        "detail": {
            "eventSource": source,
            "eventName": name,
            "requestParameters": params,
            "responseElements": response or {},
            "userIdentity": {"type": "IAMUser", "userName": user, "arn": f"arn:aws:iam::{account}:user/{user}"},
        },
    }


# ---------- S3 ----------

def test_public_principal_is_risky():
    policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
    assert s3_lockdown.risky_statements(policy, ACCOUNT)


def test_foreign_account_is_risky():
    policy = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "s3:*"}]}
    assert s3_lockdown.risky_statements(policy, ACCOUNT)[0]["principal"].startswith("arn:aws:iam::9999")


def test_tls_deny_and_service_principals_are_safe():
    policy = {"Statement": [
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/app"}, "Action": "s3:GetObject"},
    ]}
    assert s3_lockdown.risky_statements(policy, ACCOUNT) == []


def test_backdoor_policy_gets_deleted():
    backdoor = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::193672423079:root"}, "Action": "s3:*"}]}
    with mock.patch.object(s3_lockdown, "s3") as s3, mock.patch.object(s3_lockdown, "sns"):
        s3.get_bucket_policy.return_value = {"Policy": json.dumps(backdoor)}
        result = s3_lockdown.lambda_handler(ct_event("s3.amazonaws.com", "PutBucketPolicy", {"bucketName": "b"}), None)
    s3.delete_bucket_policy.assert_called_once_with(Bucket="b")
    s3.put_public_access_block.assert_called_once()
    assert "deleted bucket policy (saved copy below)" in result["actions"]


# ---------- IAM ----------

def test_admin_attach_quarantines_user():
    with mock.patch.object(iam_quarantine, "iam") as iam, mock.patch.object(iam_quarantine, "sns"):
        iam.list_access_keys.return_value = {"AccessKeyMetadata": [{"AccessKeyId": "AKIAEXAMPLE1", "Status": "Active"}]}
        event = ct_event("iam.amazonaws.com", "AttachUserPolicy",
                         {"userName": "stratus-red-team-user", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
        iam_quarantine.lambda_handler(event, None)
    iam.attach_user_policy.assert_called_once_with(UserName="stratus-red-team-user", PolicyArn=iam_quarantine.DENY_ALL)
    iam.update_access_key.assert_called_once()


def test_protected_user_is_never_touched():
    with mock.patch.object(iam_quarantine, "iam") as iam, mock.patch.object(iam_quarantine, "sns"):
        event = ct_event("iam.amazonaws.com", "AttachUserPolicy",
                         {"userName": "lab-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
        result = iam_quarantine.lambda_handler(event, None)
    iam.attach_user_policy.assert_not_called()
    assert result["action"] == "alert-only"


def test_key_for_self_is_allowed_key_for_other_is_disabled():
    with mock.patch.object(iam_quarantine, "iam") as iam, mock.patch.object(iam_quarantine, "sns"):
        own = ct_event("iam.amazonaws.com", "CreateAccessKey", {"userName": "alice"}, user="alice")
        assert iam_quarantine.lambda_handler(own, None)["action"] == "none"
        backdoor = ct_event("iam.amazonaws.com", "CreateAccessKey", {"userName": "victim"}, user="attacker",
                            response={"accessKey": {"accessKeyId": "AKIABACKDOOR"}})
        iam_quarantine.lambda_handler(backdoor, None)
    iam.update_access_key.assert_called_once_with(UserName="victim", AccessKeyId="AKIABACKDOOR", Status="Inactive")


def test_deny_all_attach_does_not_loop():
    """The Lambda's own AttachUserPolicy(AWSDenyAll) event must not trigger another quarantine."""
    with mock.patch.object(iam_quarantine, "iam") as iam, mock.patch.object(iam_quarantine, "sns"):
        event = ct_event("iam.amazonaws.com", "AttachUserPolicy",
                         {"userName": "x", "policyArn": "arn:aws:iam::aws:policy/AWSDenyAll"})
        assert iam_quarantine.lambda_handler(event, None)["action"] == "none"
    iam.attach_user_policy.assert_not_called()


@pytest.mark.parametrize("doc,expected", [
    ({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, True),
    ({"Statement": {"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}}, True),
    ({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}, False),
])
def test_inline_admin_detection(doc, expected):
    assert iam_quarantine.inline_policy_is_admin(json.dumps(doc)) is expected


# ---------- CloudTrail ----------

def test_stopped_trail_is_restarted():
    with mock.patch.object(reenable_cloudtrail, "cloudtrail") as ct, mock.patch.object(reenable_cloudtrail, "sns"):
        ct.get_trail_status.return_value = {"IsLogging": False}
        result = reenable_cloudtrail.lambda_handler(ct_event("cloudtrail.amazonaws.com", "StopLogging", {"name": "t"}), None)
    ct.start_logging.assert_called_once_with(Name="t")
    assert result["action"] == "start-logging"
