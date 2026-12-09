"""Validate CloudFormation YAML syntax and resource schema for monitoring_stack.yaml."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import yaml


AWS_PSEUDO_PARAMETERS = {
    "AWS::AccountId",
    "AWS::NotificationARNs",
    "AWS::NoValue",
    "AWS::Partition",
    "AWS::Region",
    "AWS::StackId",
    "AWS::StackName",
    "AWS::URLSuffix",
}

CFN_INTRINSIC_TAGS = (
    "Ref",
    "Sub",
    "GetAtt",
    "If",
    "Equals",
    "Not",
    "And",
    "Or",
    "Select",
    "Split",
    "Join",
    "FindInMap",
    "Base64",
    "ImportValue",
    "Condition",
    "Cidr",
    "GetAZs",
)

REQUIRED_IAM_ACTIONS = {
    "s3:PutBucketPublicAccessBlock",
    "s3:GetBucketPolicy",
    "s3:DeleteBucketPolicy",
    "ec2:DescribeSecurityGroups",
    "ec2:RevokeSecurityGroupIngress",
    "logs:CreateLogGroup",
    "logs:PutLogEvents",
    "sns:Publish",
}

REQUIRED_OUTPUTS = {
    "SecurityAlertsTopicArn",
    "RemediationRoleArn",
    "TestBucketName",
}


class CloudFormationLoader(yaml.SafeLoader):
    """PyYAML SafeLoader extended with AWS CloudFormation intrinsic function tags."""


def _cfn_tag_constructor(loader: CloudFormationLoader, tag_suffix: str, node: yaml.Node) -> dict[str, Any]:
    """Convert short-form CloudFormation intrinsic tags (!Ref, !Sub, etc.) to canonical dicts."""
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
    else:
        raise yaml.constructor.ConstructorError(
            "while constructing CloudFormation tag",
            node.start_mark,
            f"unsupported YAML node type for !{tag_suffix}",
            node.start_mark,
        )

    if tag_suffix == "Ref":
        return {"Ref": value}
    if tag_suffix == "Condition":
        return {"Condition": value}
    if tag_suffix == "GetAtt" and isinstance(value, str):
        return {"Fn::GetAtt": value.split(".", 1)}
    return {f"Fn::{tag_suffix}": value}


for _tag in CFN_INTRINSIC_TAGS:
    CloudFormationLoader.add_constructor(
        f"!{_tag}",
        lambda loader, node, t=_tag: _cfn_tag_constructor(loader, t, node),
    )


def load_cfn_template(template_path: Path) -> dict[str, Any]:
    """Load and parse a CloudFormation YAML template."""
    raw_text = template_path.read_text(encoding="utf-8")
    parsed = yaml.load(raw_text, Loader=CloudFormationLoader)
    if not isinstance(parsed, dict):
        raise ValueError("Template root must be a YAML mapping.")
    return parsed


def _collect_references(node: Any, refs: set[str], getatts: set[str]) -> None:
    """Recursively collect logical IDs referenced via Ref and Fn::GetAtt."""
    if isinstance(node, dict):
        if "Ref" in node and isinstance(node["Ref"], str):
            refs.add(node["Ref"])
        if "Fn::GetAtt" in node:
            target = node["Fn::GetAtt"]
            if isinstance(target, list) and target:
                getatts.add(str(target[0]))
            elif isinstance(target, str):
                getatts.add(target.split(".", 1)[0])
        for value in node.values():
            _collect_references(value, refs, getatts)
    elif isinstance(node, list):
        for item in node:
            _collect_references(item, refs, getatts)


def _validate_top_level(template: dict[str, Any], errors: list[str]) -> None:
    """Verify required top-level CloudFormation sections and types."""
    if template.get("AWSTemplateFormatVersion") != "2010-09-09":
        errors.append("AWSTemplateFormatVersion must be '2010-09-09'.")
    if not isinstance(template.get("Description"), str) or not template["Description"].strip():
        errors.append("Template Description must be a non-empty string.")
    for section in ("Parameters", "Resources", "Outputs"):
        if not isinstance(template.get(section), dict) or not template[section]:
            errors.append(f"Top-level section '{section}' must be a non-empty mapping.")


def _validate_parameters(params: dict[str, Any], errors: list[str]) -> None:
    """Verify required parameters and defaults."""
    if "NotificationEmail" not in params:
        errors.append("Missing required parameter: NotificationEmail.")
    elif params["NotificationEmail"].get("Type") != "String":
        errors.append("Parameter NotificationEmail must have Type: String.")

    if "EnvironmentName" not in params:
        errors.append("Missing required parameter: EnvironmentName.")
    else:
        env_param = params["EnvironmentName"]
        if env_param.get("Type") != "String":
            errors.append("Parameter EnvironmentName must have Type: String.")
        if env_param.get("Default") != "Production":
            errors.append("Parameter EnvironmentName must default to 'Production'.")


def _validate_resources_schema(resources: dict[str, Any], errors: list[str]) -> None:
    """Verify CloudFormation resource schema and required domain resources."""
    type_pattern = re.compile(r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$")
    for logical_id, body in resources.items():
        if not isinstance(body, dict):
            errors.append(f"Resource '{logical_id}' must be a mapping.")
            continue
        res_type = body.get("Type")
        if not isinstance(res_type, str) or not type_pattern.match(res_type):
            errors.append(f"Resource '{logical_id}' has invalid or missing Type: {res_type!r}.")
        if not isinstance(body.get("Properties"), dict):
            errors.append(f"Resource '{logical_id}' must define a Properties mapping.")

    expected_types = {
        "SecurityAlertsTopic": "AWS::SNS::Topic",
        "AuditTestBucket": "AWS::S3::Bucket",
        "VulnerableSecurityGroup": "AWS::EC2::SecurityGroup",
        "LambdaSecurityRemediationRole": "AWS::IAM::Role",
    }
    for logical_id, expected_type in expected_types.items():
        actual_type = resources.get(logical_id, {}).get("Type")
        if actual_type != expected_type:
            errors.append(
                f"Resource '{logical_id}' expected Type '{expected_type}', found {actual_type!r}."
            )

    subscriptions = [
        res for res in resources.values()
        if isinstance(res, dict) and res.get("Type") == "AWS::SNS::Subscription"
    ]
    if not subscriptions:
        errors.append("Missing AWS::SNS::Subscription resource for NotificationEmail alerts.")


def _validate_iam_role(resources: dict[str, Any], errors: list[str]) -> None:
    """Verify LambdaSecurityRemediationRole least-privilege permissions and trust policy."""
    role = resources.get("LambdaSecurityRemediationRole", {})
    props = role.get("Properties", {})
    assume_doc = props.get("AssumeRolePolicyDocument", {})
    assume_stmts = assume_doc.get("Statement", [])
    lambda_trusted = any(
        stmt.get("Effect") == "Allow"
        and stmt.get("Principal", {}).get("Service") == "lambda.amazonaws.com"
        for stmt in assume_stmts
        if isinstance(stmt, dict)
    )
    if not lambda_trusted:
        errors.append("LambdaSecurityRemediationRole must trust lambda.amazonaws.com.")

    granted_actions: set[str] = set()
    for policy in props.get("Policies", []):
        doc = policy.get("PolicyDocument", {})
        for stmt in doc.get("Statement", []):
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            for action in actions:
                if action == "*" or action.endswith(":*"):
                    errors.append(
                        f"LambdaSecurityRemediationRole violates least privilege with wildcard action {action!r}."
                    )
                granted_actions.add(action)

    missing_actions = sorted(REQUIRED_IAM_ACTIONS - granted_actions)
    if missing_actions:
        errors.append(f"LambdaSecurityRemediationRole missing required actions: {missing_actions}.")


def _validate_eventbridge_rules(resources: dict[str, Any], errors: list[str]) -> None:
    """Verify EventBridge rules cover S3 drift and 0.0.0.0/0 SG ingress and target Lambda + SNS."""
    rules = {
        lid: res
        for lid, res in resources.items()
        if isinstance(res, dict) and res.get("Type") == "AWS::Events::Rule"
    }
    if len(rules) < 2:
        errors.append("Expected at least 2 AWS::Events::Rule resources (S3 drift and SG ingress).")
        return

    s3_rule_found = False
    sg_rule_found = False

    for lid, rule in rules.items():
        props = rule.get("Properties", {})
        pattern = props.get("EventPattern", {})
        detail = pattern.get("detail", {})
        event_names = set(detail.get("eventName", []))
        targets = props.get("Targets", [])
        target_text = yaml.safe_dump(targets)

        if {"PutBucketPublicAccessBlock", "PutBucketPolicy"}.issubset(event_names):
            s3_rule_found = True
        if "AuthorizeSecurityGroupIngress" in event_names and "0.0.0.0/0" in yaml.safe_dump(pattern):
            sg_rule_found = True

        has_sns = "SecurityAlertsTopic" in target_text
        has_lambda = "Lambda" in target_text
        if not (has_sns and has_lambda):
            errors.append(
                f"EventBridge rule '{lid}' must target both a remediation Lambda function and SecurityAlertsTopic."
            )

    if not s3_rule_found:
        errors.append("Missing EventBridge rule catching PutBucketPublicAccessBlock and PutBucketPolicy.")
    if not sg_rule_found:
        errors.append("Missing EventBridge rule catching AuthorizeSecurityGroupIngress with 0.0.0.0/0.")


def _validate_references_and_outputs(
    template: dict[str, Any],
    errors: list[str],
) -> None:
    """Verify all Ref/GetAtt logical targets exist and required Outputs are present."""
    params = set(template.get("Parameters", {}).keys())
    resources = template.get("Resources", {})
    resource_ids = set(resources.keys())
    outputs = template.get("Outputs", {})

    missing_outputs = sorted(REQUIRED_OUTPUTS - set(outputs.keys()))
    if missing_outputs:
        errors.append(f"Missing required Outputs: {missing_outputs}.")

    for out_name, out_body in outputs.items():
        if not isinstance(out_body, dict) or "Value" not in out_body:
            errors.append(f"Output '{out_name}' must define a Value.")

    refs: set[str] = set()
    getatts: set[str] = set()
    _collect_references(resources, refs, getatts)
    _collect_references(outputs, refs, getatts)

    valid_refs = params | resource_ids | AWS_PSEUDO_PARAMETERS
    unknown_refs = sorted(refs - valid_refs)
    if unknown_refs:
        errors.append(f"Unknown !Ref logical IDs: {unknown_refs}.")

    unknown_getatts = sorted(getatts - resource_ids)
    if unknown_getatts:
        errors.append(f"Unknown !GetAtt resource IDs: {unknown_getatts}.")


def validate_template(template_path: Path) -> list[str]:
    """Run all syntax and schema checks against the CloudFormation template."""
    errors: list[str] = []
    template = load_cfn_template(template_path)
    _validate_top_level(template, errors)

    params = template.get("Parameters", {})
    resources = template.get("Resources", {})
    if isinstance(params, dict):
        _validate_parameters(params, errors)
    if isinstance(resources, dict):
        _validate_resources_schema(resources, errors)
        _validate_iam_role(resources, errors)
        _validate_eventbridge_rules(resources, errors)
    _validate_references_and_outputs(template, errors)
    return errors


def main() -> int:
    """CLI entry point for validating monitoring_stack.yaml."""
    default_path = Path(__file__).resolve().parent / "monitoring_stack.yaml"
    template_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else default_path

    if not template_path.is_file():
        print(f"[ERROR] Template file not found: {template_path}", file=sys.stderr)
        return 1

    try:
        template = load_cfn_template(template_path)
        errors = validate_template(template_path)
    except yaml.YAMLError as exc:
        print(f"[FAIL] YAML syntax error in {template_path}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Unexpected validation error: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"[FAIL] Validation failed for {template_path} with {len(errors)} error(s):")
        for idx, err in enumerate(errors, start=1):
            print(f"  {idx}. {err}")
        return 1

    resources = template.get("Resources", {})
    outputs = template.get("Outputs", {})
    params = template.get("Parameters", {})
    print(f"[PASS] CloudFormation template is valid: {template_path}")
    print(f"  - Parameters ({len(params)}): {', '.join(params.keys())}")
    print(f"  - Resources ({len(resources)}): {', '.join(resources.keys())}")
    print(f"  - Outputs ({len(outputs)}): {', '.join(outputs.keys())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
