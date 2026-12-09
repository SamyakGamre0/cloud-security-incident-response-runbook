"""Automated EC2 Security Group Permissive Ingress Remediation Playbook (NIST SP 800-61 Phase 3)."""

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

CRITICAL_PORTS = {22, 3389}
WORLDWIDE_CIDR = "0.0.0.0/0"


def is_dry_run_enabled() -> bool:
    """Return True when the DRY_RUN environment variable is set to a truthy value."""
    return os.environ.get("DRY_RUN", "false").strip().lower() in {"1", "true", "yes", "on"}


def _normalize_port_range(permission: dict[str, Any]) -> tuple[str, int | None, int | None]:
    """Normalize protocol, from_port, and to_port from either CloudTrail or EC2 Describe API shapes."""
    protocol = str(permission.get("ipProtocol") or permission.get("IpProtocol") or "-1")
    raw_from = permission.get("fromPort") if "fromPort" in permission else permission.get("FromPort")
    raw_to = permission.get("toPort") if "toPort" in permission else permission.get("ToPort")
    from_port = int(raw_from) if raw_from is not None else None
    to_port = int(raw_to) if raw_to is not None else None
    return protocol, from_port, to_port


def is_prohibited_port_range(protocol: str, from_port: int | None, to_port: int | None) -> bool:
    """Return True if the rule exposes SSH (22), RDP (3389), or all ports (0-65535 / -1).

    Args:
        protocol: IP protocol string (e.g., ``"tcp"``, ``"udp"``, ``"-1"``).
        from_port: Start port or None for protocol ``-1``.
        to_port: End port or None for protocol ``-1``.

    Returns:
        True when the rule opens port 22, port 3389, or 0-65535 / all traffic.
    """
    if protocol == "-1":
        return True
    if from_port is None or to_port is None:
        return False
    if from_port <= 0 and to_port >= 65535:
        return True
    return any(from_port <= port <= to_port for port in CRITICAL_PORTS)


def format_port_label(protocol: str, from_port: int | None, to_port: int | None) -> str:
    """Return a human-readable label describing the offending protocol and port range."""
    if protocol == "-1" or (from_port == 0 and to_port == 65535):
        return f"{protocol}:0-65535 (ALL PORTS)"
    if from_port == to_port:
        if from_port == 22:
            return f"{protocol}:22 (SSH)"
        if from_port == 3389:
            return f"{protocol}:3389 (RDP)"
        return f"{protocol}:{from_port}"
    return f"{protocol}:{from_port}-{to_port}"


def _extract_ip_ranges(permission: dict[str, Any]) -> list[str]:
    """Extract CIDR IPv4 strings from either CloudTrail items or EC2 IpRanges structures."""
    cidrs: list[str] = []
    ec2_ranges = permission.get("IpRanges", [])
    if isinstance(ec2_ranges, list):
        for entry in ec2_ranges:
            if isinstance(entry, dict) and entry.get("CidrIp"):
                cidrs.append(str(entry["CidrIp"]))

    ct_ranges = permission.get("ipRanges", {})
    if isinstance(ct_ranges, dict):
        items = ct_ranges.get("items", [])
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, dict) and entry.get("cidrIp"):
                    cidrs.append(str(entry["cidrIp"]))
    return cidrs


def extract_sg_event_metadata(event: dict[str, Any]) -> tuple[str, str, str, list[dict[str, Any]]]:
    """Extract Security Group ID, perpetrator principal, timestamp, and CloudTrail permissions.

    Args:
        event: Raw EventBridge CloudTrail event payload for ``AuthorizeSecurityGroupIngress``.

    Returns:
        Tuple of ``(group_id, perpetrator, timestamp, raw_ip_permissions)``.

    Raises:
        ValueError: If ``groupId`` cannot be extracted from the event payload.
    """
    incident = parse_eventbridge_incident(event)
    detail = event.get("detail", {}) if isinstance(event.get("detail"), dict) else {}
    req_params = detail.get("requestParameters", {}) if isinstance(detail.get("requestParameters"), dict) else {}

    group_id = str(req_params.get("groupId") or "")
    if not group_id:
        raise ValueError("Unable to extract Security Group groupId from EventBridge event payload.")

    raw_perms: list[dict[str, Any]] = []
    ip_perms_obj = req_params.get("ipPermissions", {})
    if isinstance(ip_perms_obj, dict) and isinstance(ip_perms_obj.get("items"), list):
        raw_perms = [p for p in ip_perms_obj["items"] if isinstance(p, dict)]
    elif req_params.get("cidrIp"):
        raw_perms = [
            {
                "ipProtocol": req_params.get("ipProtocol", "tcp"),
                "fromPort": req_params.get("fromPort"),
                "toPort": req_params.get("toPort"),
                "ipRanges": {"items": [{"cidrIp": req_params["cidrIp"]}]},
            }
        ]

    perpetrator = incident.get("actor", "UnknownPrincipal")
    timestamp = incident.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return group_id, perpetrator, timestamp, raw_perms


def find_offending_permissions(
    permissions: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Filter ingress rules to those exposing critical ports or 0-65535 to 0.0.0.0/0.

    Returns revoke-ready EC2 ``IpPermissions`` structures targeting only ``0.0.0.0/0``
    so non-worldwide CIDR rules on the same Security Group remain intact.

    Args:
        permissions: List of ingress permission dicts from EC2 DescribeSecurityGroups or CloudTrail.

    Returns:
        Tuple of ``(revoke_ip_permissions, offending_port_labels)``.
    """
    revoke_list: list[dict[str, Any]] = []
    offending_labels: list[str] = []

    for perm in permissions:
        protocol, from_port, to_port = _normalize_port_range(perm)
        cidrs = _extract_ip_ranges(perm)
        if WORLDWIDE_CIDR not in cidrs:
            continue
        if not is_prohibited_port_range(protocol, from_port, to_port):
            continue

        revoke_entry: dict[str, Any] = {
            "IpProtocol": protocol,
            "IpRanges": [{"CidrIp": WORLDWIDE_CIDR}],
        }
        if protocol != "-1" and from_port is not None and to_port is not None:
            revoke_entry["FromPort"] = from_port
            revoke_entry["ToPort"] = to_port

        revoke_list.append(revoke_entry)
        offending_labels.append(format_port_label(protocol, from_port, to_port))

    return revoke_list, offending_labels


def remediate_permissive_security_group(
    event: dict[str, Any],
    ec2_client: Any | None = None,
    sns_client: Any | None = None,
    topic_arn: str | None = None,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Revoke 0.0.0.0/0 SSH, RDP, or all-port ingress rules and publish an SNS alert.

    Args:
        event: EventBridge payload triggering remediation.
        ec2_client: Optional injected boto3 EC2 client.
        sns_client: Optional injected boto3 SNS client.
        topic_arn: Optional SNS topic ARN override (defaults to ``SNS_TOPIC_ARN`` env var).
        dry_run: Optional dry-run override (defaults to ``DRY_RUN`` env var).

    Returns:
        Structured remediation report including Group ID, offending ports, and perpetrator.
    """
    effective_dry_run = is_dry_run_enabled() if dry_run is None else dry_run
    effective_topic_arn = os.environ.get("SNS_TOPIC_ARN", "") if topic_arn is None else topic_arn

    if ec2_client is None or (sns_client is None and effective_topic_arn):
        import boto3

        if ec2_client is None:
            ec2_client = boto3.client("ec2")
        if sns_client is None and effective_topic_arn:
            sns_client = boto3.client("sns")

    group_id, perpetrator, timestamp, event_perms = extract_sg_event_metadata(event)
    incident = parse_eventbridge_incident(event)
    incident["resource_id"] = group_id
    incident["actor"] = perpetrator
    incident["timestamp"] = timestamp

    live_perms: list[dict[str, Any]] = []
    described_ok = False
    try:
        described = ec2_client.describe_security_groups(GroupIds=[group_id])
        groups = described.get("SecurityGroups", [])
        if groups:
            live_perms = groups[0].get("IpPermissions", [])
            described_ok = True
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Unable to describe Security Group '%s' (%s); falling back to CloudTrail event permissions.",
            group_id,
            exc,
        )

    candidate_perms = live_perms if described_ok else event_perms
    revoke_permissions, offending_ports = find_offending_permissions(candidate_perms)

    if not revoke_permissions:
        return {
            "statusCode": 200,
            "status": "no_action_needed",
            "group_id": group_id,
            "perpetrator": perpetrator,
            "offending_ports": [],
            "dry_run": effective_dry_run,
            "action_taken": "No prohibited 0.0.0.0/0 rules (22, 3389, 0-65535) currently active.",
            "sns_result": {"published": False, "reason": "no_prohibited_rules"},
        }

    ports_summary = ", ".join(offending_ports)
    if effective_dry_run:
        action_taken = f"DRY_RUN: Would revoke 0.0.0.0/0 ingress on {group_id} for [{ports_summary}]"
        logger.info("%s", action_taken)
    else:
        ec2_client.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=revoke_permissions,
        )
        action_taken = f"Revoked 0.0.0.0/0 ingress on {group_id} for [{ports_summary}]"
        logger.info("%s", action_taken)

    subject, body = format_email_alert(
        incident=incident,
        action_taken=action_taken,
        dry_run=effective_dry_run,
        extra_metadata={
            "GroupID": group_id,
            "OffendingPorts": ports_summary,
            "Perpetrator": perpetrator,
            "ExposedCIDR": WORLDWIDE_CIDR,
        },
    )

    sns_result: dict[str, Any] = {"published": False, "reason": "not_configured"}
    if effective_topic_arn and sns_client is not None:
        sns_result = publish_sns_alert(sns_client, effective_topic_arn, subject, body)

    return {
        "statusCode": 200,
        "status": "remediated" if not effective_dry_run else "dry_run",
        "group_id": group_id,
        "perpetrator": perpetrator,
        "offending_ports": offending_ports,
        "revoked_permissions": revoke_permissions,
        "dry_run": effective_dry_run,
        "action_taken": action_taken,
        "sns_result": sns_result,
    }


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entry point for automated Security Group permissive ingress containment.

    Args:
        event: EventBridge CloudTrail event payload for ``AuthorizeSecurityGroupIngress``.
        context: AWS Lambda runtime context object.

    Returns:
        JSON-serializable execution result with status code and containment metadata.
    """
    try:
        result = remediate_permissive_security_group(event)
        logger.info("Security Group remediation result: %s", json.dumps(result))
        return result
    except ValueError as exc:
        logger.error("Invalid Security Group remediation event payload: %s", exc)
        return {"statusCode": 400, "status": "error", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unhandled error during Security Group ingress remediation: %s", exc)
        return {"statusCode": 500, "status": "error", "error": str(exc)}
