"""Unit tests for automated AWS security remediation playbooks and alerting handler."""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

REPO_ROOT = Path(__file__).resolve().parent.parent
LAMBDA_DIR = REPO_ROOT / "lambda"
EVENTS_DIR = REPO_ROOT / "simulation" / "events"


def _load_lambda_modules() -> None:
    """Import lambda playbooks from disk, or from the Lambda feature branch if unmerged."""
    module_names = ("alerting_handler", "remediate_s3_public", "remediate_permissive_sg")
    if (LAMBDA_DIR / "remediate_s3_public.py").is_file():
        if str(LAMBDA_DIR) not in sys.path:
            sys.path.insert(0, str(LAMBDA_DIR))
        return

    for mod_name in module_names:
        if mod_name in sys.modules:
            continue
        source_code = None
        for ref in ("Automated-Remediation-Lambda-Playbooks", "origin/Automated-Remediation-Lambda-Playbooks"):
            proc = subprocess.run(
                ["git", "show", f"{ref}:lambda/{mod_name}.py"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                source_code = proc.stdout
                break
        if source_code is None:
            raise ModuleNotFoundError(
                f"Cannot find lambda/{mod_name}.py on disk or in git branch Automated-Remediation-Lambda-Playbooks."
            )
        module = types.ModuleType(mod_name)
        module.__file__ = str(LAMBDA_DIR / f"{mod_name}.py")
        sys.modules[mod_name] = module
        exec(compile(source_code, module.__file__, "exec"), module.__dict__)


_load_lambda_modules()

import alerting_handler  # noqa: E402
import remediate_permissive_sg  # noqa: E402
import remediate_s3_public  # noqa: E402


@pytest.fixture()
def s3_leak_event() -> dict:
    """Load the mock S3 public access block drift event payload."""
    return json.loads((EVENTS_DIR / "s3_leak_event.json").read_text(encoding="utf-8"))


@pytest.fixture()
def permissive_sg_event() -> dict:
    """Load the mock EC2 Security Group 0.0.0.0/0 SSH ingress event payload."""
    return json.loads((EVENTS_DIR / "permissive_sg_event.json").read_text(encoding="utf-8"))


def test_alerting_handler_parses_cloudtrail_and_formats_alerts(s3_leak_event: dict) -> None:
    """Alerting handler parses CloudTrail EventBridge payloads and respects SNS subject limit."""
    incident = alerting_handler.parse_eventbridge_incident(s3_leak_event)
    assert incident["event_name"] == "PutBucketPublicAccessBlock"
    assert incident["resource_id"] == "audit-test-bucket-123456789012-us-east-1"
    assert "ContractorReadOnlyRole" in incident["actor"]
    assert incident["source_ip"] == "198.51.100.77"

    subject, body = alerting_handler.format_email_alert(
        incident,
        action_taken="Enforced PublicAccessBlock",
        dry_run=False,
    )
    assert len(subject) <= 100
    assert "audit-test-bucket-123456789012-us-east-1" in body
    assert "Enforced PublicAccessBlock" in body

    slack_payload = alerting_handler.format_slack_alert(incident, action_taken="Containment done")
    assert "attachments" in slack_payload
    assert slack_payload["attachments"][0]["color"] == "#D92D20"


def test_remediate_s3_public_enforces_pab_deletes_wildcard_policy_and_alerts(s3_leak_event: dict) -> None:
    """S3 remediation enables all 4 PublicAccessBlock flags, deletes wildcard policy, and notifies SNS."""
    mock_s3 = MagicMock()
    mock_s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::audit-test-bucket-123456789012-us-east-1/*",
                    }
                ],
            }
        )
    }
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-123"}

    result = remediate_s3_public.remediate_s3_public_exposure(
        event=s3_leak_event,
        s3_client=mock_s3,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=False,
    )

    assert result["statusCode"] == 200
    assert result["status"] == "remediated"
    assert result["bucket_name"] == "audit-test-bucket-123456789012-us-east-1"
    assert result["wildcard_statements_removed"] == 1

    mock_s3.put_public_access_block.assert_called_once_with(
        Bucket="audit-test-bucket-123456789012-us-east-1",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    mock_s3.delete_bucket_policy.assert_called_once_with(
        Bucket="audit-test-bucket-123456789012-us-east-1"
    )
    mock_s3.put_bucket_policy.assert_not_called()
    mock_sns.publish.assert_called_once()
    published_msg = mock_sns.publish.call_args.kwargs["Message"]
    assert "audit-test-bucket-123456789012-us-east-1" in published_msg
    assert "ContractorReadOnlyRole" in published_msg


def test_remediate_s3_public_retains_non_wildcard_statements(s3_leak_event: dict) -> None:
    """S3 remediation strips only wildcard statements while preserving authorized IAM statements."""
    mock_s3 = MagicMock()
    safe_statement = {
        "Sid": "AllowTLSOnlyAccountRole",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::123456789012:role/AppRole"},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::audit-test-bucket-123456789012-us-east-1/*",
    }
    mock_s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    safe_statement,
                    {
                        "Sid": "WildcardAWS",
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::audit-test-bucket-123456789012-us-east-1/*",
                    },
                ],
            }
        )
    }
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-456"}

    result = remediate_s3_public.remediate_s3_public_exposure(
        event=s3_leak_event,
        s3_client=mock_s3,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=False,
    )

    assert result["wildcard_statements_removed"] == 1
    mock_s3.delete_bucket_policy.assert_not_called()
    mock_s3.put_bucket_policy.assert_called_once()
    updated_policy = json.loads(mock_s3.put_bucket_policy.call_args.kwargs["Policy"])
    assert updated_policy["Statement"] == [safe_statement]


def test_remediate_s3_public_handles_no_bucket_policy_and_dry_run(s3_leak_event: dict) -> None:
    """Dry-run skips mutations and NoSuchBucketPolicy is handled gracefully."""
    mock_s3 = MagicMock()
    mock_s3.get_bucket_policy.side_effect = ClientError(
        {"Error": {"Code": "NoSuchBucketPolicy", "Message": "Not found"}},
        "GetBucketPolicy",
    )
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-dry"}

    result = remediate_s3_public.remediate_s3_public_exposure(
        event=s3_leak_event,
        s3_client=mock_s3,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=True,
    )

    assert result["status"] == "dry_run"
    assert result["dry_run"] is True
    mock_s3.put_public_access_block.assert_not_called()
    mock_s3.delete_bucket_policy.assert_not_called()
    assert "[DRY-RUN]" in mock_sns.publish.call_args.kwargs["Subject"]


def test_remediate_permissive_sg_revokes_ssh_and_alerts(permissive_sg_event: dict) -> None:
    """SG remediation revokes 0.0.0.0/0 port 22 rule and alerts SNS with Group ID, port, and actor."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-0a1b2c3d4e5f67890",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                ],
            }
        ]
    }
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-sg-1"}

    result = remediate_permissive_sg.remediate_permissive_security_group(
        event=permissive_sg_event,
        ec2_client=mock_ec2,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=False,
    )

    assert result["statusCode"] == 200
    assert result["status"] == "remediated"
    assert result["group_id"] == "sg-0a1b2c3d4e5f67890"
    assert "tcp:22 (SSH)" in result["offending_ports"]
    assert "dev-engineer-jdoe" in result["perpetrator"]

    mock_ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId="sg-0a1b2c3d4e5f67890",
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    mock_sns.publish.assert_called_once()
    msg = mock_sns.publish.call_args.kwargs["Message"]
    assert "sg-0a1b2c3d4e5f67890" in msg
    assert "tcp:22 (SSH)" in msg
    assert "dev-engineer-jdoe" in msg


@pytest.mark.parametrize(
    ("permission", "expected_label"),
    [
        (
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            "tcp:3389 (RDP)",
        ),
        (
            {
                "IpProtocol": "tcp",
                "FromPort": 0,
                "ToPort": 65535,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            "tcp:0-65535 (ALL PORTS)",
        ),
        (
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            "-1:0-65535 (ALL PORTS)",
        ),
    ],
)
def test_remediate_permissive_sg_catches_rdp_and_all_ports(
    permissive_sg_event: dict,
    permission: dict,
    expected_label: str,
) -> None:
    """SG remediation detects RDP (3389), 0-65535, and -1 protocol exposures to 0.0.0.0/0."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{"GroupId": "sg-0a1b2c3d4e5f67890", "IpPermissions": [permission]}]
    }
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-sg-2"}

    result = remediate_permissive_sg.remediate_permissive_security_group(
        event=permissive_sg_event,
        ec2_client=mock_ec2,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=False,
    )

    assert result["status"] == "remediated"
    assert expected_label in result["offending_ports"]
    mock_ec2.revoke_security_group_ingress.assert_called_once()


def test_remediate_permissive_sg_ignores_non_prohibited_rules(permissive_sg_event: dict) -> None:
    """SG remediation takes no action when 0.0.0.0/0 is only on port 443 or SSH is restricted."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-0a1b2c3d4e5f67890",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    },
                ],
            }
        ]
    }
    mock_sns = MagicMock()

    result = remediate_permissive_sg.remediate_permissive_security_group(
        event=permissive_sg_event,
        ec2_client=mock_ec2,
        sns_client=mock_sns,
        topic_arn="arn:aws:sns:us-east-1:123456789012:Alerts",
        dry_run=False,
    )

    assert result["status"] == "no_action_needed"
    mock_ec2.revoke_security_group_ingress.assert_not_called()
    mock_sns.publish.assert_not_called()


def test_lambda_handlers_return_400_on_invalid_payloads(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both Lambda entry points gracefully return HTTP 400 when required resource IDs are missing."""
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    s3_res = remediate_s3_public.lambda_handler({"detail": {}}, None)
    sg_res = remediate_permissive_sg.lambda_handler({"detail": {}}, None)

    assert s3_res["statusCode"] == 400
    assert s3_res["status"] == "error"
    assert sg_res["statusCode"] == 400
    assert sg_res["status"] == "error"
