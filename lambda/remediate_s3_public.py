"""Automated S3 Public Access Remediation Playbook (NIST SP 800-61 Phase 3 Containment)."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

try:
    from .alerting_handler import (
        format_email_alert,
        parse_eventbridge_incident,
        publish_sns_alert,
    )
except ImportError:
    from alerting_handler import (  # type: ignore[no-redef]
        format_email_alert,
        parse_eventbridge_incident,
        publish_sns_alert,
    )

logger = logging.getLogger(__name__)
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

FULL_PUBLIC_ACCESS_BLOCK: dict[str, bool] = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def is_dry_run_enabled() -> bool:
    """Return True when the DRY_RUN environment variable is set to a truthy value."""
    return os.environ.get("DRY_RUN", "false").strip().lower() in {"1", "true", "yes", "on"}


def extract_s3_event_metadata(event: dict[str, Any]) -> tuple[str, str, str]:
    """Extract target bucket name, initiating principal, and timestamp from an EventBridge event.

    Supports both CloudTrail S3 API events and GuardDuty S3 findings.

    Args:
        event: Raw EventBridge event dictionary.

    Returns:
        Tuple of ``(bucket_name, principal, event_timestamp)``.

    Raises:
        ValueError: If no S3 bucket name can be extracted from the event payload.
    """
    incident = parse_eventbridge_incident(event)
    detail = event.get("detail", {}) if isinstance(event.get("detail"), dict) else {}

    bucket_name = ""
    req_params = detail.get("requestParameters", {})
    if isinstance(req_params, dict) and req_params.get("bucketName"):
        bucket_name = str(req_params["bucketName"])
    else:
        s3_details = detail.get("resource", {}).get("s3BucketDetails", [])
        if isinstance(s3_details, list) and s3_details and isinstance(s3_details[0], dict):
            bucket_name = str(s3_details[0].get("name", ""))

    if not bucket_name:
        raise ValueError("Unable to extract S3 bucket_name from EventBridge event payload.")

    principal = incident.get("actor", "UnknownPrincipal")
    timestamp = incident.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return bucket_name, principal, timestamp


def has_wildcard_principal(statement: dict[str, Any]) -> bool:
    """Determine whether an IAM/S3 policy statement grants access to a wildcard principal.

    Args:
        statement: Single policy statement dictionary from an S3 bucket policy.

    Returns:
        True if the statement's Principal includes ``"*"`` or ``{"AWS": "*"}``.
    """
    principal = statement.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for principal_value in principal.values():
            if principal_value == "*":
                return True
            if isinstance(principal_value, list) and "*" in principal_value:
                return True
    return False


def enforce_public_access_block(
    s3_client: Any,
    bucket_name: str,
    dry_run: bool = False,
) -> str:
    """Enforce all four S3 Public Access Block settings on the target bucket.

    Args:
        s3_client: Boto3 S3 client (or compatible mock).
        bucket_name: Target S3 bucket name.
        dry_run: When True, logs the intended call without modifying AWS state.

    Returns:
        Action description string describing the Public Access Block outcome.
    """
    if dry_run:
        logger.info("[DRY_RUN] Would enforce PutPublicAccessBlock=True on bucket '%s'.", bucket_name)
        return "DRY_RUN: Skipped PutPublicAccessBlock (all 4 flags would be set to True)"

    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration=FULL_PUBLIC_ACCESS_BLOCK,
    )
    logger.info("Enforced full PublicAccessBlock on bucket '%s'.", bucket_name)
    return "Enforced PutPublicAccessBlock (all 4 flags set to True)"


def audit_and_remediate_bucket_policy(
    s3_client: Any,
    bucket_name: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Audit the bucket policy and remove any wildcard ``Principal: *`` statements.

    If every statement in the policy uses a wildcard principal, the entire bucket policy
    is deleted. If non-wildcard statements remain, the sanitized policy is re-applied.

    Args:
        s3_client: Boto3 S3 client (or compatible mock).
        bucket_name: Target S3 bucket name.
        dry_run: When True, audits the policy without executing PutBucketPolicy or DeleteBucketPolicy.

    Returns:
        Dictionary summarizing policy audit results and remediation action taken.
    """
    try:
        response = s3_client.get_bucket_policy(Bucket=bucket_name)
    except Exception as exc:  # noqa: BLE001
        error_code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if error_code == "NoSuchBucketPolicy":
            logger.info("No bucket policy attached to '%s'; nothing to purge.", bucket_name)
            return {"policy_found": False, "wildcard_statements_removed": 0, "action": "No bucket policy present"}
        raise

    raw_policy = response.get("Policy", "{}")
    policy_doc = json.loads(raw_policy) if isinstance(raw_policy, str) else dict(raw_policy)
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    safe_statements = [stmt for stmt in statements if not has_wildcard_principal(stmt)]
    removed_count = len(statements) - len(safe_statements)

    if removed_count == 0:
        return {
            "policy_found": True,
            "wildcard_statements_removed": 0,
            "action": "Audited bucket policy; no wildcard principal statements found",
        }

    if not safe_statements:
        if dry_run:
            action = f"DRY_RUN: Would delete bucket policy ({removed_count} wildcard statement(s) detected)"
        else:
            s3_client.delete_bucket_policy(Bucket=bucket_name)
            action = f"Deleted bucket policy containing {removed_count} wildcard principal statement(s)"
        logger.info("%s on bucket '%s'.", action, bucket_name)
        return {
            "policy_found": True,
            "wildcard_statements_removed": removed_count,
            "action": action,
        }

    policy_doc["Statement"] = safe_statements
    if dry_run:
        action = (
            f"DRY_RUN: Would strip {removed_count} wildcard statement(s) and retain "
            f"{len(safe_statements)} authorized statement(s)"
        )
    else:
        s3_client.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy_doc))
        action = (
            f"Removed {removed_count} wildcard principal statement(s) and retained "
            f"{len(safe_statements)} authorized statement(s)"
        )
    logger.info("%s on bucket '%s'.", action, bucket_name)
    return {
        "policy_found": True,
        "wildcard_statements_removed": removed_count,
        "action": action,
    }


def remediate_s3_public_exposure(
    event: dict[str, Any],
    s3_client: Any | None = None,
    sns_client: Any | None = None,
    topic_arn: str | None = None,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Execute end-to-end containment for a public S3 bucket exposure event.

    Args:
        event: EventBridge payload triggering remediation.
        s3_client: Optional injected boto3 S3 client (useful for testing/simulation).
        sns_client: Optional injected boto3 SNS client.
        topic_arn: Optional SNS topic ARN override (defaults to ``SNS_TOPIC_ARN`` env var).
        dry_run: Optional dry-run override (defaults to ``DRY_RUN`` env var).

    Returns:
        Structured remediation execution report suitable for CloudWatch logs and callers.
    """
    effective_dry_run = is_dry_run_enabled() if dry_run is None else dry_run
    effective_topic_arn = os.environ.get("SNS_TOPIC_ARN", "") if topic_arn is None else topic_arn

    if s3_client is None or (sns_client is None and effective_topic_arn):
        import boto3

        if s3_client is None:
            s3_client = boto3.client("s3")
        if sns_client is None and effective_topic_arn:
            sns_client = boto3.client("sns")

    bucket_name, principal, timestamp = extract_s3_event_metadata(event)
    incident = parse_eventbridge_incident(event)
    incident["resource_id"] = bucket_name
    incident["actor"] = principal
    incident["timestamp"] = timestamp

    pab_action = enforce_public_access_block(s3_client, bucket_name, dry_run=effective_dry_run)
    policy_result = audit_and_remediate_bucket_policy(
        s3_client,
        bucket_name,
        dry_run=effective_dry_run,
    )
    combined_action = f"{pab_action}; {policy_result['action']}"

    subject, body = format_email_alert(
        incident=incident,
        action_taken=combined_action,
        dry_run=effective_dry_run,
        extra_metadata={
            "Bucket": bucket_name,
            "Actor": principal,
            "WildcardStatementsRemoved": policy_result["wildcard_statements_removed"],
            "ContainmentTimestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )

    sns_result: dict[str, Any] = {"published": False, "reason": "not_configured"}
    if effective_topic_arn and sns_client is not None:
        sns_result = publish_sns_alert(sns_client, effective_topic_arn, subject, body)

    return {
        "statusCode": 200,
        "status": "remediated" if not effective_dry_run else "dry_run",
        "bucket_name": bucket_name,
        "principal": principal,
        "timestamp": timestamp,
        "dry_run": effective_dry_run,
        "action_taken": combined_action,
        "wildcard_statements_removed": policy_result["wildcard_statements_removed"],
        "sns_result": sns_result,
    }


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entry point for automated S3 public exposure containment.

    Args:
        event: EventBridge CloudTrail or GuardDuty event payload.
        context: AWS Lambda runtime context object.

    Returns:
        JSON-serializable execution result with status code and containment metadata.
    """
    try:
        result = remediate_s3_public_exposure(event)
        logger.info("S3 remediation result: %s", json.dumps(result))
        return result
    except ValueError as exc:
        logger.error("Invalid S3 remediation event payload: %s", exc)
        return {"statusCode": 400, "status": "error", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unhandled error during S3 public access remediation: %s", exc)
        return {"statusCode": 500, "status": "error", "error": str(exc)}
