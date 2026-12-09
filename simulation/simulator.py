"""Offline Incident Response Simulation Runner for AWS Remediation Playbooks."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import types
import uuid
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError
from tabulate import tabulate

REPO_ROOT = Path(__file__).resolve().parent.parent
LAMBDA_DIR = REPO_ROOT / "lambda"
EVENTS_DIR = Path(__file__).resolve().parent / "events"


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

from alerting_handler import parse_eventbridge_incident  # noqa: E402
from remediate_permissive_sg import (  # noqa: E402
    extract_sg_event_metadata,
    remediate_permissive_security_group,
)
from remediate_s3_public import (  # noqa: E402
    extract_s3_event_metadata,
    remediate_s3_public_exposure,
)

MOCK_SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:Production-security-alerts-topic"


class MockS3Client:
    """In-memory mock of boto3 S3 client for offline remediation simulation."""

    def __init__(self, initial_buckets: dict[str, dict[str, Any]]) -> None:
        self.buckets = initial_buckets
        self.api_calls: list[str] = []

    def put_public_access_block(
        self,
        Bucket: str,
        PublicAccessBlockConfiguration: dict[str, bool],
    ) -> dict[str, Any]:
        """Record PublicAccessBlock enforcement on the simulated bucket."""
        self.api_calls.append(f"s3:PutBucketPublicAccessBlock({Bucket})")
        bucket = self.buckets.setdefault(Bucket, {})
        bucket["public_access_block"] = dict(PublicAccessBlockConfiguration)
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def get_bucket_policy(self, Bucket: str) -> dict[str, Any]:
        """Return the simulated bucket policy or raise NoSuchBucketPolicy."""
        self.api_calls.append(f"s3:GetBucketPolicy({Bucket})")
        policy = self.buckets.get(Bucket, {}).get("policy")
        if not policy:
            raise ClientError(
                {"Error": {"Code": "NoSuchBucketPolicy", "Message": "The bucket policy does not exist"}},
                "GetBucketPolicy",
            )
        return {"Policy": json.dumps(policy)}

    def put_bucket_policy(self, Bucket: str, Policy: str) -> dict[str, Any]:
        """Update the simulated bucket policy."""
        self.api_calls.append(f"s3:PutBucketPolicy({Bucket})")
        self.buckets.setdefault(Bucket, {})["policy"] = json.loads(Policy)
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}

    def delete_bucket_policy(self, Bucket: str) -> dict[str, Any]:
        """Delete the simulated bucket policy."""
        self.api_calls.append(f"s3:DeleteBucketPolicy({Bucket})")
        if Bucket in self.buckets:
            self.buckets[Bucket]["policy"] = None
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}


class MockEC2Client:
    """In-memory mock of boto3 EC2 client for offline Security Group simulation."""

    def __init__(self, security_groups: dict[str, list[dict[str, Any]]]) -> None:
        self.security_groups = security_groups
        self.api_calls: list[str] = []

    def describe_security_groups(self, GroupIds: list[str]) -> dict[str, Any]:
        """Return simulated Security Group ingress permissions."""
        self.api_calls.append(f"ec2:DescribeSecurityGroups({','.join(GroupIds)})")
        groups = []
        for gid in GroupIds:
            if gid in self.security_groups:
                groups.append({"GroupId": gid, "IpPermissions": self.security_groups[gid]})
        return {"SecurityGroups": groups}

    def revoke_security_group_ingress(
        self,
        GroupId: str,
        IpPermissions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Remove matching CIDR ranges from the simulated Security Group."""
        self.api_calls.append(f"ec2:RevokeSecurityGroupIngress({GroupId})")
        current = self.security_groups.get(GroupId, [])
        for revoke_rule in IpPermissions:
            r_proto = revoke_rule.get("IpProtocol")
            r_from = revoke_rule.get("FromPort")
            r_to = revoke_rule.get("ToPort")
            r_cidrs = {item["CidrIp"] for item in revoke_rule.get("IpRanges", [])}
            updated: list[dict[str, Any]] = []
            for rule in current:
                same_proto = rule.get("IpProtocol") == r_proto
                same_ports = rule.get("FromPort") == r_from and rule.get("ToPort") == r_to
                if same_proto and same_ports:
                    remaining_ranges = [
                        ip_r for ip_r in rule.get("IpRanges", []) if ip_r.get("CidrIp") not in r_cidrs
                    ]
                    if remaining_ranges:
                        new_rule = dict(rule)
                        new_rule["IpRanges"] = remaining_ranges
                        updated.append(new_rule)
                else:
                    updated.append(rule)
            current = updated
        self.security_groups[GroupId] = current
        return {"Return": True}


class MockSNSClient:
    """In-memory mock of boto3 SNS client capturing dispatched incident notifications."""

    def __init__(self) -> None:
        self.published_messages: list[dict[str, str]] = []

    def publish(self, TopicArn: str, Subject: str, Message: str) -> dict[str, str]:
        """Capture an SNS publish call and return a synthetic MessageId."""
        message_id = f"sim-msg-{uuid.uuid4().hex[:12]}"
        self.published_messages.append(
            {
                "MessageId": message_id,
                "TopicArn": TopicArn,
                "Subject": Subject,
                "Message": Message,
            }
        )
        return {"MessageId": message_id}


def _print_stage_progress(stage_line: str) -> None:
    """Print the standardized real-time remediation progression line."""
    print(f"  {stage_line}")


def run_s3_simulation(dry_run: bool = False) -> dict[str, Any]:
    """Simulate S3 public access drift detection and automated containment."""
    event_path = EVENTS_DIR / "s3_leak_event.json"
    event = json.loads(event_path.read_text(encoding="utf-8"))
    bucket_name, principal, _ = extract_s3_event_metadata(event)

    mock_s3 = MockS3Client(
        initial_buckets={
            bucket_name: {
                "public_access_block": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "SimulatedPublicLeakRead",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": f"arn:aws:s3:::{bucket_name}/*",
                        }
                    ],
                },
            }
        }
    )
    mock_sns = MockSNSClient()

    print("\n[Scenario 1] S3 Public Bucket Exposure & Policy Drift")
    _print_stage_progress(
        "[EVENT RECEIVED] -> [PARSING EVENT] -> [POLICY DRIFT DETECTED] -> "
        "[REMEDIATION EXECUTED] -> [ALERT DISPATCHED TO SNS]"
    )

    t0 = time.perf_counter()
    parsed = parse_eventbridge_incident(event)
    result = remediate_s3_public_exposure(
        event=event,
        s3_client=mock_s3,
        sns_client=mock_sns,
        topic_arn=MOCK_SNS_TOPIC_ARN,
        dry_run=dry_run,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    print(f"  -> Parsed Event: {parsed['event_name']} on '{bucket_name}' by '{principal}'")
    print(f"  -> Mock AWS Calls: {', '.join(mock_s3.api_calls)}")
    if mock_sns.published_messages:
        print(f"  -> SNS Subject: {mock_sns.published_messages[0]['Subject']}")

    return {
        "scenario": "S3 Public Exposure",
        "resource": bucket_name,
        "actor": principal.split("/")[-1],
        "trigger": parsed["event_name"],
        "status": result["status"].upper(),
        "action": result["action_taken"],
        "sns_dispatched": bool(mock_sns.published_messages),
        "duration_ms": f"{elapsed_ms} ms",
    }


def run_sg_simulation(dry_run: bool = False) -> dict[str, Any]:
    """Simulate EC2 Security Group 0.0.0.0/0 SSH ingress drift and automated revocation."""
    event_path = EVENTS_DIR / "permissive_sg_event.json"
    event = json.loads(event_path.read_text(encoding="utf-8"))
    group_id, perpetrator, _, _ = extract_sg_event_metadata(event)

    mock_ec2 = MockEC2Client(
        security_groups={
            group_id: [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "Internal HTTPS"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Temporary SSH debug access"}],
                },
            ]
        }
    )
    mock_sns = MockSNSClient()

    print("\n[Scenario 2] Permissive Security Group Ingress (0.0.0.0/0)")
    _print_stage_progress(
        "[EVENT RECEIVED] -> [PARSING EVENT] -> [POLICY DRIFT DETECTED] -> "
        "[REMEDIATION EXECUTED] -> [ALERT DISPATCHED TO SNS]"
    )

    t0 = time.perf_counter()
    parsed = parse_eventbridge_incident(event)
    result = remediate_permissive_security_group(
        event=event,
        ec2_client=mock_ec2,
        sns_client=mock_sns,
        topic_arn=MOCK_SNS_TOPIC_ARN,
        dry_run=dry_run,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    print(f"  -> Parsed Event: {parsed['event_name']} on '{group_id}' by '{perpetrator}'")
    print(f"  -> Mock AWS Calls: {', '.join(mock_ec2.api_calls)}")
    print(f"  -> Remaining Safe Rules on {group_id}: {mock_ec2.security_groups[group_id]}")
    if mock_sns.published_messages:
        print(f"  -> SNS Subject: {mock_sns.published_messages[0]['Subject']}")

    return {
        "scenario": "Permissive SG Ingress",
        "resource": group_id,
        "actor": perpetrator.split("/")[-1],
        "trigger": f"{parsed['event_name']} ({', '.join(result['offending_ports'])})",
        "status": result["status"].upper(),
        "action": result["action_taken"],
        "sns_dispatched": bool(mock_sns.published_messages),
        "duration_ms": f"{elapsed_ms} ms",
    }


def main() -> int:
    """Run all offline incident response simulations and render a summary table."""
    parser = argparse.ArgumentParser(description="Offline AWS Security Incident Response Simulator")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run remediation playbooks in dry-run mode without mutating mock AWS state.",
    )
    args = parser.parse_args()

    print("=" * 80)
    print("CLOUD SECURITY INCIDENT RESPONSE - OFFLINE PLAYBOOK SIMULATOR (NIST SP 800-61)")
    print("=" * 80)

    summaries = [
        run_s3_simulation(dry_run=args.dry_run),
        run_sg_simulation(dry_run=args.dry_run),
    ]

    table_rows = [
        [
            item["scenario"],
            item["resource"],
            item["actor"],
            item["trigger"],
            item["status"],
            "YES" if item["sns_dispatched"] else "NO",
            item["duration_ms"],
        ]
        for item in summaries
    ]
    headers = ["Scenario", "Resource", "Actor", "Trigger / Drift", "Status", "SNS Alert", "Latency"]

    print("\n" + "=" * 80)
    print("INCIDENT RESOLUTION SUMMARY")
    print("=" * 80)
    print(tabulate(table_rows, headers=headers, tablefmt="grid"))
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
