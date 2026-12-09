# Cloud Security Incident Response Runbook & Automated Remediation

Enterprise-grade AWS Security Incident Response framework, Infrastructure-as-Code (IaC) detection stack, automated Python SOAR remediation playbooks, and offline event simulation engine aligned strictly with **NIST SP 800-61 Rev. 2**.

---

## Executive Summary

Modern cloud environments experience configuration drift and credential compromise at machine speed—publicly exposed Amazon S3 buckets and `0.0.0.0/0` Security Group rules are routinely discovered by automated internet scanners within minutes.

This repository bridges **human incident command** and **automated sub-second containment** under the **NIST SP 800-61 Rev. 2** (*Computer Security Incident Handling Guide*) lifecycle:

1. **Detection & Triage:** Real-time AWS CloudTrail and GuardDuty telemetry routed through Amazon EventBridge.
2. **Analysis & Scope:** Pre-remediation forensic snapshotting, data classification validation, and Amazon Athena log correlation.
3. **Immediate Containment:** Event-driven AWS Lambda playbooks enforcing S3 Public Access Block, purging wildcard bucket policies, and revoking permissive Security Group ingress rules—with a manual CLI/Console fallback guide when automation is throttled or blocked.
4. **Eradication & Recovery:** Cross-account persistence auditing, STS session revocation, IaC golden-state restoration, and post-recovery verification.
5. **Post-Incident Activity:** Blameless Post-Incident Review (PIR) templates, Root-Cause Analysis (RCA) matrices, and CSPM/SCP baseline hardening.

---

## Incident Response Architecture

### End-to-End Detection & Containment Flow

```text
AWS API Mutation / Finding
   │  (PutBucketPublicAccessBlock, PutBucketPolicy, AuthorizeSecurityGroupIngress)
   ▼
AWS CloudTrail / GuardDuty
   │
   ▼
Amazon EventBridge Rules
   ├──► Target 1: AWS Lambda Auto-Remediation
   │       ├── remediate_s3_public.py       (Enforce 4x PublicAccessBlock + purge "*" policies)
   │       └── remediate_permissive_sg.py   (Revoke 0.0.0.0/0 on ports 22, 3389, 0-65535)
   │               │
   │               ▼
   │       alerting_handler.py ──► Amazon SNS Topic (SecurityAlertsTopic) ──► Email / Slack
   │
   └──► Target 2: Amazon SNS Direct Notification (InputTransformer P1 Summary)
```

```mermaid
flowchart LR
    CT["AWS CloudTrail / GuardDuty"] --> EB["Amazon EventBridge"]
    EB -->|"Rule 1: S3 Public Drift"| L1["Lambda: remediate_s3_public.py"]
    EB -->|"Rule 2: SG 0.0.0.0/0 Ingress"| L2["Lambda: remediate_permissive_sg.py"]
    EB -->|"Direct P1 Alert"| SNS["Amazon SNS: SecurityAlertsTopic"]
    L1 -->|"Contain + Format Alert"| AH["alerting_handler.py"]
    L2 -->|"Revoke + Format Alert"| AH
    AH --> SNS
    SNS --> SOC["Cloud SecOps / Incident Commander"]
```

---

## Runbooks Included

| Runbook | Purpose | Key Coverage |
| :--- | :--- | :--- |
| [`runbooks/S3_LEAK_RUNBOOK.md`](runbooks/S3_LEAK_RUNBOOK.md) | **P1 / Critical S3 Public Exposure & Exfiltration Response** | Full 6-phase NIST SP 800-61 workflow with explicit **Incident Commander**, **Cloud SecOps**, and **Forensics Lead** role callouts, GuardDuty/EventBridge detection patterns, Athena S3 access log queries, emergency quarantine policies, STS revocation, and PIR/RCA templates. |
| [`runbooks/MANUAL_INTERVENTION_GUIDE.md`](runbooks/MANUAL_INTERVENTION_GUIDE.md) | **Break-Glass Manual Fallback & Forensics Guide** | Operational fallback procedures for Lambda timeouts, API throttling, or SCP blocks. Includes CLI/Console commands for S3 account-level Public Access Block, CloudTrail export & Athena exfiltration tracing, `AWSDenyAll` IAM attachment, STS `aws:TokenIssueTime` token revocation, and the escalation contact matrix. |

---

## Automated Remediation Playbooks

All playbooks live in `lambda/`, include full type annotations and docstrings, support `DRY_RUN=true` safe validation mode, and use least-privilege IAM permissions:

- **Public S3 Access Blocking ([`lambda/remediate_s3_public.py`](lambda/remediate_s3_public.py)):**
  - Triggered by EventBridge on CloudTrail S3 policy/PAB mutations or GuardDuty `Policy:S3/BucketPublicAccessGranted`.
  - Extracts `bucket_name` and initiating `principal`, enforces all four `PutPublicAccessBlock` flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`), audits the bucket policy to delete wildcard `"Principal": "*"` statements (preserving authorized non-wildcard statements when present), and publishes an incident summary to SNS.
- **Ingress Security Group Lockdown ([`lambda/remediate_permissive_sg.py`](lambda/remediate_permissive_sg.py)):**
  - Triggered by EventBridge on `AuthorizeSecurityGroupIngress` events opening `0.0.0.0/0`.
  - Evaluates live Security Group rules (with CloudTrail event fallback) for worldwide exposure on ports `22` (SSH), `3389` (RDP), or `0-65535` / protocol `-1`.
  - Immediately invokes `ec2.revoke_security_group_ingress()` targeting only the offending `0.0.0.0/0` rules while leaving internal CIDR rules intact, and dispatches an SNS alert identifying Group ID, offending ports, and perpetrator.
- **Alert Parser & Formatter ([`lambda/alerting_handler.py`](lambda/alerting_handler.py)):**
  - Normalizes raw EventBridge CloudTrail and GuardDuty payloads into standardized incident dictionaries and formats SNS Email (100-char safe subject) and Slack Block Kit webhook payloads.

---

## Deployment Instructions (AWS CloudFormation)

The monitoring, simulation drift targets, least-privilege IAM role, remediation Lambdas, and EventBridge rules are defined in [`cloudformation/monitoring_stack.yaml`](cloudformation/monitoring_stack.yaml).

### 1. Validate the CloudFormation Template Locally

```bash
pip install -r requirements.txt
python cloudformation/validate_template.py
```

### 2. Deploy the Stack to AWS

```bash
aws cloudformation deploy \
  --template-file cloudformation/monitoring_stack.yaml \
  --stack-name cloud-sec-ir-monitoring-prod \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    NotificationEmail="secops-alerts@example.com" \
    EnvironmentName="Production"
```

*Confirm the SNS email subscription sent to `NotificationEmail` to activate alert delivery.*

### Stack Parameters & Outputs

- **Parameters:** `NotificationEmail` (alert recipient), `EnvironmentName` (defaults to `Production`).
- **Outputs:** `SecurityAlertsTopicArn`, `RemediationRoleArn`, `TestBucketName`, `VulnerableSecurityGroupId`.

---

## Offline Simulation & Local Verification

Reviewers and security engineers can validate both remediation playbooks locally **without AWS credentials or live cloud resources**.

### 1. Install Dependencies

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Offline Simulation Engine

```bash
python simulation/simulator.py
```

To preview remediation behavior without mutating mock AWS state:

```bash
python simulation/simulator.py --dry-run
```

The simulator replays realistic CloudTrail payloads from `simulation/events/`, prints real-time stage progression (`[EVENT RECEIVED] -> [PARSING EVENT] -> [POLICY DRIFT DETECTED] -> [REMEDIATION EXECUTED] -> [ALERT DISPATCHED TO SNS]`), and renders an incident resolution summary table.

### 3. Run the Automated Pytest Suite

```bash
pytest tests/ -v
```

---

## Repository Directory Structure

```text
cloud-security-incident-response-runbook/
├── .gitignore
├── README.md
├── requirements.txt
├── cloudformation/
│   ├── monitoring_stack.yaml           # IaC stack: SNS, drift test resources, IAM role, Lambdas, EventBridge
│   └── validate_template.py            # Offline YAML syntax & CloudFormation schema validator
├── lambda/
│   ├── alerting_handler.py             # EventBridge/GuardDuty parser & Email/Slack formatter
│   ├── remediate_permissive_sg.py      # Auto-revocation for 0.0.0.0/0 SSH/RDP/0-65535 ingress rules
│   └── remediate_s3_public.py          # Auto-containment for public S3 buckets & wildcard policies
├── runbooks/
│   ├── MANUAL_INTERVENTION_GUIDE.md    # Break-glass CLI/Console fallback, Athena forensics & escalation matrix
│   └── S3_LEAK_RUNBOOK.md              # Enterprise 6-phase NIST SP 800-61 S3 leak incident runbook
├── simulation/
│   ├── simulator.py                    # Offline simulation runner with mock AWS S3/EC2/SNS clients
│   └── events/
│       ├── permissive_sg_event.json    # Mock CloudTrail AuthorizeSecurityGroupIngress (port 22 -> 0.0.0.0/0)
│       └── s3_leak_event.json          # Mock CloudTrail PutBucketPublicAccessBlock drift event
└── tests/
    └── test_playbooks.py               # Pytest unit & integration tests with mocked boto3 clients
```
