"""General-purpose CloudWatch and EventBridge security incident parser and alert formatter."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

MAX_SNS_SUBJECT_LENGTH = 100


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_principal(detail: dict[str, Any]) -> str:
    """Extract the initiating IAM principal ARN or identifier from a CloudTrail or GuardDuty detail block."""
    user_identity = detail.get("userIdentity")
    if isinstance(user_identity, dict):
        return (
            user_identity.get("arn")
            or user_identity.get("principalId")
            or user_identity.get("userName")
            or user_identity.get("type")
            or "UnknownPrincipal"
        )

    service = detail.get("service")
    if isinstance(service, dict):
        action = service.get("action", {})
        aws_api_call = action.get("awsApiCallAction", {})
        caller_type = aws_api_call.get("callerType")
        if caller_type:
            return str(caller_type)
    return "UnknownPrincipal"


def _extract_source_ip(detail: dict[str, Any]) -> str:
    """Extract the source IP address from a CloudTrail or GuardDuty event detail."""
    if detail.get("sourceIPAddress"):
        return str(detail["sourceIPAddress"])

    service = detail.get("service", {})
    action = service.get("action", {})
    for action_key in ("awsApiCallAction", "networkConnectionAction", "portProbeAction"):
        sub = action.get(action_key, {})
        remote_ip = sub.get("remoteIpDetails", {}).get("ipAddressV4")
        if remote_ip:
            return str(remote_ip)
    return "UnknownIP"


def parse_eventbridge_incident(event: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw CloudWatch / EventBridge security event into a normalized incident dictionary.

    Supports both ``AWS API Call via CloudTrail`` and ``GuardDuty Finding`` event schemas.

    Args:
        event: Raw EventBridge event payload.

    Returns:
        Normalized incident metadata dictionary containing severity, resource, actor,
        timestamp, and raw detail attributes.
    """
    detail = event.get("detail", {})
    if not isinstance(detail, dict):
        detail = {}

    detail_type = str(event.get("detail-type", "UnknownEvent"))
    source = str(event.get("source", "aws.unknown"))
    account_id = str(event.get("account") or detail.get("accountId") or "UnknownAccount")
    region = str(event.get("region") or detail.get("region") or "UnknownRegion")
    timestamp = str(detail.get("eventTime") or event.get("time") or _utc_now_iso())

    if detail_type == "GuardDuty Finding" or source == "aws.guardduty":
        finding_type = str(detail.get("type", "GuardDutyFinding"))
        severity_score = float(detail.get("severity", 7.0))
        severity = "P1 / CRITICAL" if severity_score >= 7.0 else "P2 / HIGH"
        s3_details = detail.get("resource", {}).get("s3BucketDetails", [])
        bucket_name = s3_details[0].get("name") if s3_details else None
        instance_id = detail.get("resource", {}).get("instanceDetails", {}).get("instanceId")
        resource_id = str(bucket_name or instance_id or detail.get("id") or "UnknownResource")
        event_name = finding_type
    else:
        event_name = str(detail.get("eventName", "UnknownAPICall"))
        req_params = detail.get("requestParameters", {}) or {}
        resource_id = str(
            req_params.get("bucketName")
            or req_params.get("groupId")
            or req_params.get("groupName")
            or "UnknownResource"
        )
        severity = "P1 / CRITICAL"

    return {
        "severity": severity,
        "detail_type": detail_type,
        "source": source,
        "event_name": event_name,
        "account_id": account_id,
        "region": region,
        "timestamp": timestamp,
        "actor": _extract_principal(detail),
        "source_ip": _extract_source_ip(detail),
        "user_agent": str(detail.get("userAgent", "UnknownUserAgent")),
        "resource_id": resource_id,
        "event_id": str(event.get("id") or detail.get("eventID") or "N/A"),
    }


def format_email_alert(
    incident: dict[str, Any],
    action_taken: str | None = None,
    dry_run: bool = False,
    extra_metadata: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Format a normalized security incident into an SNS email subject and body.

    Args:
        incident: Normalized incident metadata from :func:`parse_eventbridge_incident`.
        action_taken: Human-readable summary of automated containment executed.
        dry_run: Indicates whether remediation ran in dry-run mode.
        extra_metadata: Optional key-value context (e.g., offending ports, policy summary).

    Returns:
        A tuple of ``(subject, body)`` suitable for ``sns:Publish``.
    """
    mode_tag = "[DRY-RUN] " if dry_run else ""
    raw_subject = (
        f"{mode_tag}[{incident.get('severity', 'P1 / CRITICAL')}] "
        f"{incident.get('event_name', 'SecurityIncident')} on {incident.get('resource_id', 'Unknown')}"
    )
    subject = raw_subject[:MAX_SNS_SUBJECT_LENGTH]

    lines = [
        f"CLOUD SECURITY INCIDENT ALERT {mode_tag}".strip(),
        "=" * 60,
        f"Severity       : {incident.get('severity', 'P1 / CRITICAL')}",
        f"Event / Trigger: {incident.get('event_name', 'Unknown')}",
        f"Resource       : {incident.get('resource_id', 'Unknown')}",
        f"Actor/Principal: {incident.get('actor', 'UnknownPrincipal')}",
        f"Source IP      : {incident.get('source_ip', 'UnknownIP')}",
        f"AWS Account    : {incident.get('account_id', 'UnknownAccount')}",
        f"AWS Region     : {incident.get('region', 'UnknownRegion')}",
        f"Timestamp (UTC): {incident.get('timestamp', _utc_now_iso())}",
        f"Event ID       : {incident.get('event_id', 'N/A')}",
        f"Dry-Run Mode   : {'ENABLED' if dry_run else 'DISABLED'}",
    ]

    if action_taken:
        lines.append(f"Action Taken   : {action_taken}")

    if extra_metadata:
        lines.append("-" * 60)
        lines.append("Additional Context:")
        for key, value in extra_metadata.items():
            lines.append(f"  - {key}: {value}")

    lines.extend(
        [
            "=" * 60,
            "Framework: NIST SP 800-61 Rev. 2 | Escalate to Incident Commander if unauthorized.",
        ]
    )
    return subject, "\n".join(lines)


def format_slack_alert(
    incident: dict[str, Any],
    action_taken: str | None = None,
    dry_run: bool = False,
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Format a normalized security incident into a Slack Block Kit webhook payload.

    Args:
        incident: Normalized incident metadata from :func:`parse_eventbridge_incident`.
        action_taken: Human-readable summary of automated containment executed.
        dry_run: Indicates whether remediation ran in dry-run mode.
        extra_metadata: Optional additional fields to display in Slack blocks.

    Returns:
        Dictionary structured for Slack Incoming Webhooks.
    """
    mode_prefix = "[DRY-RUN] " if dry_run else ""
    header_text = (
        f"{mode_prefix}:rotating_light: [{incident.get('severity', 'P1 / CRITICAL')}] "
        f"{incident.get('event_name', 'SecurityIncident')}"
    )

    fields = [
        {"type": "mrkdwn", "text": f"*Resource:*\n`{incident.get('resource_id', 'Unknown')}`"},
        {"type": "mrkdwn", "text": f"*Actor:*\n`{incident.get('actor', 'UnknownPrincipal')}`"},
        {"type": "mrkdwn", "text": f"*Source IP:*\n`{incident.get('source_ip', 'UnknownIP')}`"},
        {
            "type": "mrkdwn",
            "text": f"*Account / Region:*\n`{incident.get('account_id')}` (`{incident.get('region')}`)",
        },
        {"type": "mrkdwn", "text": f"*Timestamp:*\n`{incident.get('timestamp', _utc_now_iso())}`"},
        {"type": "mrkdwn", "text": f"*Dry-Run:*\n`{dry_run}`"},
    ]

    if extra_metadata:
        for key, value in extra_metadata.items():
            fields.append({"type": "mrkdwn", "text": f"*{key}:*\n`{value}`"})

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header_text[:150]}},
        {"type": "section", "fields": fields[:10]},
    ]

    if action_taken:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Automated Containment:*\n{action_taken}"},
            }
        )

    return {
        "text": f"{header_text} on {incident.get('resource_id', 'Unknown')}",
        "attachments": [{"color": "#D92D20" if not dry_run else "#F79009", "blocks": blocks}],
    }


def publish_sns_alert(
    sns_client: Any,
    topic_arn: str,
    subject: str,
    message: str,
) -> dict[str, Any]:
    """Publish a formatted alert message to an Amazon SNS topic.

    Args:
        sns_client: Boto3 SNS client (or compatible mock).
        topic_arn: Target SNS topic ARN.
        subject: Email/notification subject (truncated to 100 characters for SNS limits).
        message: Formatted alert body.

    Returns:
        SNS publish response dictionary, or an error summary if publishing fails.
    """
    if not topic_arn:
        logger.warning("SNS_TOPIC_ARN is not configured; skipping SNS publish.")
        return {"published": False, "reason": "missing_topic_arn"}

    safe_subject = subject[:MAX_SNS_SUBJECT_LENGTH]
    try:
        response = sns_client.publish(
            TopicArn=topic_arn,
            Subject=safe_subject,
            Message=message,
        )
        return {"published": True, "message_id": response.get("MessageId")}
    except Exception as exc:  # noqa: BLE001
        logger.exception("Failed to publish alert to SNS topic %s: %s", topic_arn, exc)
        return {"published": False, "error": str(exc)}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entry point for parsing EventBridge security alerts into Email & Slack payloads.

    Args:
        event: Raw EventBridge or CloudWatch event JSON.
        context: AWS Lambda runtime context object.

    Returns:
        Parsed incident summary along with formatted email and Slack alert payloads.
    """
    dry_run = os.environ.get("DRY_RUN", "false").strip().lower() in {"1", "true", "yes"}
    topic_arn = os.environ.get("SNS_TOPIC_ARN", "")

    incident = parse_eventbridge_incident(event)
    subject, email_body = format_email_alert(
        incident=incident,
        action_taken="Triage alert dispatched via Alerting Handler.",
        dry_run=dry_run,
    )
    slack_payload = format_slack_alert(
        incident=incident,
        action_taken="Triage alert dispatched via Alerting Handler.",
        dry_run=dry_run,
    )

    sns_result: dict[str, Any] = {"published": False, "reason": "not_configured"}
    if topic_arn:
        import boto3

        sns_client = boto3.client("sns")
        sns_result = publish_sns_alert(sns_client, topic_arn, subject, email_body)

    logger.info("Processed security alert event: %s", json.dumps(incident))
    return {
        "statusCode": 200,
        "incident": incident,
        "email_subject": subject,
        "email_body": email_body,
        "slack_payload": slack_payload,
        "sns_result": sns_result,
    }
