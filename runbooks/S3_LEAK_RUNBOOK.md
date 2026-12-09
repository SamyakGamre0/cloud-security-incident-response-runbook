# Incident Response Runbook: Public S3 Bucket Exposure & Sensitive Data Exfiltration Attempt

| Metadata Field | Value |
| :--- | :--- |
| **Runbook ID** | `IR-AWS-S3-001` |
| **Framework Alignment** | NIST SP 800-61 Rev. 2 (*Computer Security Incident Handling Guide*) |
| **Severity Level** | **P1 / Critical** (Immediate Page — 15-Minute SLA) |
| **Primary Triggers / IoCs** | GuardDuty Finding `Policy:S3/BucketPublicAccessGranted`; CloudTrail `PutBucketAcl`, `PutBucketPolicy`, `DeleteBucketPublicAccessBlock`, or `PutBucketPublicAccessBlock` (disabling blocks) by an unrecognized, anomalous, or unauthorized IAM principal |
| **Attack Vector / MITRE ATT&CK** | `T1530` (Data from Cloud Storage Object), `T1562.007` (Impair Defenses), `T1098` (Account Manipulation), `T1537` (Transfer Data to Cloud Account) |
| **Incident Roles** | **Incident Commander (IC)**, **Cloud SecOps**, **Forensics Lead** |
| **Target Environment** | AWS Multi-Account Organizations (Production & Sensitive Data Workloads) |

---

## Executive Summary & Incident Command Structure

This runbook governs the end-to-end response to an unauthorized public exposure of an Amazon S3 bucket and potential sensitive data exfiltration. Because public S3 exposures can result in automated scraping within seconds of policy modification, **containment of public access takes immediate precedence**, balanced carefully with **forensic state preservation** (capturing bucket policies, ACLs, and CloudTrail logs prior to mutation).

### Role Responsibilities & Escalation Matrix

| Role | Primary Responsibilities | Escalation / Handoff SLA |
| :--- | :--- | :--- |
| **Incident Commander (IC)** | Owns incident lifecycle, declares P1 bridge, coordinates Legal/Compliance/DPO notification, approves disruptive containment actions (e.g., revoking production IAM roles), and leads Post-Incident Review. | Engagement within **10 minutes** of alert |
| **Cloud SecOps** | Executes triage, verifies automated Lambda containment, applies S3 Public Access Block, quarantines bucket policies, revokes compromised IAM sessions/keys, and restores golden baselines. | Triage & containment within **15 minutes** |
| **Forensics Lead** | Preserves immutable pre-remediation configuration snapshots, correlates CloudTrail management/data events, queries S3 Server Access Logs, assesses exfiltration blast radius, and maintains chain of custody. | Evidence capture prior to or parallel with manual remediation (**< 15 minutes**) |

> [!CAUTION]
> **Evidence Preservation Rule:** Automated containment (Lambda) MUST snapshot the existing bucket policy, ACL, and Public Access Block configuration to an isolated Forensics WORM bucket *before* overwriting or deleting them. If performing manual containment, **Forensics Lead** or **Cloud SecOps** must capture the current state first unless active mass exfiltration is confirmed in progress.

---

## Triggers & Indicators of Compromise (IoCs)

An incident is declared **P1 / Critical** when any of the following triggers occur on an account or bucket outside an approved public-asset allowlist (e.g., CloudFront Origin static marketing buckets explicitly tagged `PublicAllowed=true`):

1. **AWS GuardDuty Finding:**
   - `Policy:S3/BucketPublicAccessGranted` (Account-level or bucket-level public access block disabled, or ACL/Policy grants `AllUsers` / `AuthenticatedUsers` / Principal `"*"` without restrictive `aws:SourceArn` or `aws:SourceVpc` conditions).
   - `Discovery:S3/MaliciousIPCaller` or `Exfiltration:S3/ObjectRead.Unusual` or `Impact:S3/PermissionsModification.Unusual`.
2. **AWS CloudTrail Management Events (`s3.amazonaws.com`):**
   - `PutBucketAcl` setting `x-amz-acl: public-read`, `public-read-write`, or `authenticated-read`, or granting URI `http://acs.amazonaws.com/groups/global/AllUsers`.
   - `PutBucketPolicy` introducing `"Principal": "*"` or `"Principal": {"AWS": "*"}` with `s3:GetObject` / `s3:ListBucket` and missing restrictive conditions.
   - `DeleteBucketPublicAccessBlock` or `PutBucketPublicAccessBlock` setting any of `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, or `RestrictPublicBuckets` to `false`.
   - `DeleteAccountPublicAccessBlock` or `PutAccountPublicAccessBlock` weakening account-wide controls.
3. **Behavioral / Identity IoCs:**
   - API calls executed by an unrecognized IAM principal, dormant IAM user, unexpected STS assumed role, unfamiliar source IP / Tor exit node / non-corporate ASN, or anomalous `UserAgent` (e.g., `aws-cli` from a production service role normally used only by ECS/Lambda).

---

## Phase 1: Detection & Triage

**Objective:** Confirm alert fidelity, eliminate false positives against approved public buckets, establish the P1 Incident Bridge, and capture initial telemetry.

### 1.1 EventBridge Detection Pattern

Verify that Amazon EventBridge is routing both GuardDuty findings and CloudTrail S3 policy/ACL mutation events to the SOC SOAR pipeline (SNS/PagerDuty + automated remediation Lambda):

```json
{
  "source": ["aws.guardduty", "aws.s3"],
  "detail-type": [
    "GuardDuty Finding",
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "$or": [
      {
        "type": ["Policy:S3/BucketPublicAccessGranted"]
      },
      {
        "eventSource": ["s3.amazonaws.com"],
        "eventName": [
          "PutBucketAcl",
          "PutBucketPolicy",
          "DeleteBucketPublicAccessBlock",
          "PutBucketPublicAccessBlock"
        ]
      }
    ]
  }
}
```

### 1.2 Triage Checklist & Role Actions

- **[Cloud SecOps]** Acknowledge the PagerDuty/SOC alert within **5 minutes**.
- **[Cloud SecOps]** Inspect the GuardDuty finding or EventBridge payload to extract:
  - `accountId`, `awsRegion`, `resource.s3BucketDetails[].name` (or `requestParameters.bucketName`)
  - `userIdentity.arn`, `userIdentity.principalId`, `sourceIPAddress`, `userAgent`, `eventTime`
  - Whether automated Lambda remediation has already executed (`RemediationStatus=SUCCEEDED` vs. `FAILED`).
- **[Cloud SecOps]** Verify against the CMDB / Resource Tagging allowlist (`PublicAllowed=true` AND `ApprovedBy` tag present). If not explicitly allowlisted, **escalate immediately to P1**.
- **[Incident Commander]** Open the P1 War Room / Incident Bridge, assign ticket ID (e.g., `INC-YYYYMMDD-XXXX`), and notify **Forensics Lead**, **Data Governance / Legal** (if bucket classification is `Confidential` or `Restricted`), and the **Bucket Owner**.

### 1.3 Parsing GuardDuty Findings & CloudTrail Events

**[Cloud SecOps]** Pull the full GuardDuty finding details and correlate with CloudTrail events in the 30-minute window surrounding the alert:

```bash
# 1. Fetch GuardDuty finding details
aws guardduty get-findings \
  --detector-id <DETECTOR_ID> \
  --finding-ids <FINDING_ID> \
  --output json > evidence_guardduty_finding.json

# 2. Query CloudTrail for the triggering S3 API calls
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=ResourceName,AttributeValue=<BUCKET_NAME> \
  --start-time <EVENT_TIME_MINUS_30M_ISO8601> \
  --end-time <EVENT_TIME_PLUS_15M_ISO8601> \
  --output json > evidence_cloudtrail_bucket_events.json

# 3. Query CloudTrail for all recent actions by the suspect IAM principal
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=<SUSPECT_PRINCIPAL_NAME> \
  --start-time <EVENT_TIME_MINUS_2H_ISO8601> \
  --end-time <CURRENT_TIME_ISO8601> \
  --output json > evidence_cloudtrail_principal_activity.json
```

**Triage Decision Gate:**
- If `userIdentity` is unknown, originates from an external/untrusted IP, or disabled S3 Public Access Block without a matching Change Request (CR), **proceed immediately to Phase 2 and Phase 3 in parallel**.
- Note: **Cloud SecOps** executes automated/manual containment (Phase 3) immediately upon confirming unauthorized public exposure, while **Forensics Lead** concurrently executes Phase 2 data scoping and log preservation.

---

## Phase 2: Analysis & Scope

**Objective:** Determine the exact data classification of the exposed bucket, evaluate whether sensitive objects were listed or exfiltrated, and map the attacker's lateral movement or reconnaissance scope.

### 2.1 Snapshot Bucket Configuration (Before Destructive Changes)

**[Forensics Lead]** Capture the pre-remediation configuration state of the affected bucket and store hashes (`sha256sum`) in the incident evidence vault:

```bash
BUCKET="<BUCKET_NAME>"
mkdir -p ./evidence_${BUCKET}

aws s3api get-public-access-block --bucket "$BUCKET" > ./evidence_${BUCKET}/pab.json 2>&1 || true
aws s3api get-bucket-policy --bucket "$BUCKET" > ./evidence_${BUCKET}/policy.json 2>&1 || true
aws s3api get-bucket-acl --bucket "$BUCKET" > ./evidence_${BUCKET}/acl.json 2>&1 || true
aws s3api get-bucket-tagging --bucket "$BUCKET" > ./evidence_${BUCKET}/tags.json 2>&1 || true
aws s3api get-bucket-logging --bucket "$BUCKET" > ./evidence_${BUCKET}/logging.json 2>&1 || true
aws s3api get-bucket-versioning --bucket "$BUCKET" > ./evidence_${BUCKET}/versioning.json 2>&1 || true
```

### 2.2 Data Classification & Object Tag Inspection

**[Forensics Lead]** Determine the sensitivity of the exposed data by inspecting bucket tags, object-level tags, and Amazon Macie findings (if enabled):

```bash
# Check bucket-level classification tags (e.g., DataClassification: Restricted|Confidential|Internal)
aws s3api get-bucket-tagging --bucket "$BUCKET"

# Sample object keys and check object-level tags for PII/PCI/PHI indicators
aws s3api list-objects-v2 --bucket "$BUCKET" --max-items 100 \
  --query 'Contents[].{Key:Key,Size:Size,LastModified:LastModified}' --output table

# Inspect tags on critical objects
aws s3api get-object-tagging --bucket "$BUCKET" --key "<SENSITIVE_OBJECT_KEY>"

# Check Amazon Macie for automated sensitive data discovery findings on this bucket
aws macie2 list-findings \
  --finding-criteria "{\"criterion\":{\"resourcesAffected.s3Bucket.name\":{\"eq\":[\"$BUCKET\"]}}}"
```

**[Incident Commander]** Based on data classification:
- **Restricted / PII / PCI / PHI / Credentials:** Immediately initiate Regulatory/DPO notification clock (e.g., 72-hour GDPR / SEC assessment) and engage Legal Counsel.
- **Confidential / Proprietary Source Code / Internal:** Notify Business Unit VP and Security Leadership.

### 2.3 Determining Object Access & Exfiltration via S3 Access Logs & CloudTrail Data Events

**[Forensics Lead]** Analyze S3 Server Access Logs and CloudTrail S3 Data Events (`GetObject`, `ListObjectsV2`, `HeadObject`, `CopyObject`) during the exposure window (`T_exposure_start` to `T_containment`):

#### Option A: Amazon Athena Query on S3 Server Access Logs

```sql
SELECT
    requestdatetime,
    remoteip,
    requester,
    operation,
    key,
    httpstatus,
    errorcode,
    bytessent,
    objectsize,
    useragent,
    tls_version
FROM s3_access_logs_db.access_logs
WHERE bucket = '<BUCKET_NAME>'
  AND parse_datetime(requestdatetime, 'dd/MMM/yyyy:HH:mm:ss Z')
      BETWEEN TIMESTAMP '<EXPOSURE_START_UTC>' AND TIMESTAMP '<CONTAINMENT_TIME_UTC>'
  AND operation IN ('REST.GET.OBJECT', 'REST.GET.BUCKET', 'REST.HEAD.OBJECT', 'REST.COPY.OBJECT')
  AND httpstatus IN (200, 206, 304)
ORDER BY requestdatetime ASC;
```

#### Option B: CloudTrail Data Events (Athena / CloudTrail Lake)

```sql
SELECT
    eventTime,
    sourceIPAddress,
    userAgent,
    userIdentity.arn AS principal_arn,
    eventName,
    requestParameters,
    additionalEventData,
    errorCode
FROM cloudtrail_logs
WHERE eventSource = 's3.amazonaws.com'
  AND eventName IN ('GetObject', 'ListObjects', 'ListObjectsV2', 'CopyObject')
  AND json_extract_scalar(requestParameters, '$.bucketName') = '<BUCKET_NAME>'
  AND eventTime BETWEEN '<EXPOSURE_START_ISO>' AND '<CONTAINMENT_TIME_ISO>'
  AND errorCode IS NULL
ORDER BY eventTime ASC;
```

**[Forensics Lead]** Key Exfiltration Indicators to Report to **Incident Commander**:
1. Any `requester = '-'` (anonymous unauthenticated access) returning `HTTP 200` or `206` with `bytessent > 0`.
2. External `remoteip` addresses not belonging to corporate NAT gateways, CI/CD runners, or authorized VPC endpoints.
3. Bulk `REST.GET.BUCKET` (`ListObjectsV2`) followed by high-velocity `REST.GET.OBJECT` across sensitive prefixes.
4. Cross-account `CopyObject` calls where `x-amz-copy-source` references the compromised bucket.

---

## Phase 3: Immediate Containment

**Objective:** Stop unauthorized public access and active data exfiltration immediately, and isolate the compromised IAM principal to prevent re-exposure or lateral movement.

> [!IMPORTANT]
> If the automated Lambda remediation playbook (`S3PublicExposureRemediator`) executed successfully, verify all three containment controls below are active in the AWS Console/CLI before marking Phase 3 complete.

### 3.1 Automated & Manual Activation of S3 Public Access Block

**[Cloud SecOps]** Enforce all four S3 Public Access Block settings at the **bucket level** (and verify **account-level** Public Access Block if appropriate for the account's workload profile):

```bash
# 1. Enable strict S3 Public Access Block on the compromised bucket
aws s3api put-public-access-block \
  --bucket "$BUCKET" \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# 2. Verify Public Access Block enforcement
aws s3api get-public-access-block --bucket "$BUCKET"
```

### 3.2 Bucket Policy Detachment & ACL Lockdown

**[Cloud SecOps]** After confirming **Forensics Lead** has archived the original policy and ACL (`./evidence_${BUCKET}/`), strip public permissions and apply an explicit emergency quarantine deny if active exfiltration is ongoing:

```bash
# 1. Reset Bucket ACL to private
aws s3api put-bucket-acl --bucket "$BUCKET" --acl private

# 2. Detach the compromised bucket policy (if public/untrusted statements were injected)
aws s3api delete-bucket-policy --bucket "$BUCKET"
```

*Optional Emergency Quarantine Policy (if unauthorized internal/cross-account IAM principals are still reading objects):*

```bash
cat << 'EOF' > quarantine_policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EmergencyContainmentDenyAllExceptSecOps",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::<BUCKET_NAME>",
        "arn:aws:s3:::<BUCKET_NAME>/*"
      ],
      "Condition": {
        "StringNotLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::<ACCOUNT_ID>:role/SecOpsIncidentResponseRole",
            "arn:aws:iam::<ACCOUNT_ID>:role/ForensicsReadOnlyRole"
          ]
        }
      }
    }
  ]
}
EOF

aws s3api put-bucket-policy --bucket "$BUCKET" --policy file://quarantine_policy.json
```

### 3.3 Revoking Anomalous IAM Sessions & Disabling Access Keys

**[Cloud SecOps]** Coordinate with **Incident Commander** before revoking sessions on production service roles. For any compromised IAM user or assumed role:

```bash
# 1. If IAM User: Deactivate active access keys immediately (do not delete yet for forensic audit)
aws iam list-access-keys --user-name "<SUSPECT_IAM_USER>"
aws iam update-access-key \
  --user-name "<SUSPECT_IAM_USER>" \
  --access-key-id "<ACCESS_KEY_ID>" \
  --status Inactive

# 2. Attach explicit time-based session revocation policy (AWSRevokeOlderSessions)
#    to invalidate all active STS temporary credentials issued prior to CURRENT_UTC_TIME
REVOCATION_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
cat << EOF > revoke_older_sessions.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RevokeAllSessionsBeforeTimestamp",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {
          "aws:TokenIssueTime": "${REVOCATION_TIME}"
        }
      }
    }
  ]
}
EOF

# For an IAM Role:
aws iam put-role-policy \
  --role-name "<SUSPECT_IAM_ROLE>" \
  --policy-name "IR-EmergencyRevokeOlderSessions" \
  --policy-document file://revoke_older_sessions.json

# For an IAM User:
aws iam put-user-policy \
  --user-name "<SUSPECT_IAM_USER>" \
  --policy-name "IR-EmergencyRevokeOlderSessions" \
  --policy-document file://revoke_older_sessions.json
```

---

## Phase 4: Eradication

**Objective:** Eliminate attacker persistence mechanisms, audit all cross-account trust relationships, purge unauthorized IAM/S3 artifacts, and rotate all potentially exposed credentials.

### 4.1 Auditing Cross-Account Permissions & Persistence Backdoors

**[Forensics Lead]** & **[Cloud SecOps]** Execute a comprehensive sweep for secondary backdoors created by the suspect principal:

1. **S3 Persistence Vectors:**
   - Check S3 Replication Rules (`aws s3api get-bucket-replication --bucket "$BUCKET"`) for unauthorized cross-account exfiltration replication.
   - Check S3 Event Notifications (`aws s3api get-bucket-notification-configuration --bucket "$BUCKET"`) for rogue Lambda/SQS/SNS triggers.
   - Check S3 Access Points (`aws s3control list-access-points --account-id <ACCOUNT_ID> --bucket "$BUCKET"`).
   - Check KMS Key Policies (`aws kms get-key-policy`) if the bucket uses SSE-KMS (`aws:kms`), ensuring no external AWS accounts were granted `kms:Decrypt`.
2. **IAM Persistence Vectors:**
   - Run **IAM Access Analyzer** (`aws accessanalyzer list-findings`) to detect any other external S3, KMS, IAM Role, or Lambda resource exposures across the account.
   - Inspect IAM Role Trust Policies (`AssumeRolePolicyDocument`) modified in the last 72 hours for unauthorized external `Principal.AWS` or `ExternalId` bypasses.
   - Check for newly created IAM Users, Access Keys, Login Profiles, or inline policies (`CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `UpdateAssumeRolePolicy`) in CloudTrail.

```bash
# Audit S3 replication, notifications, and access points
aws s3api get-bucket-replication --bucket "$BUCKET" 2>/dev/null || echo "No replication configured"
aws s3api get-bucket-notification-configuration --bucket "$BUCKET"
aws s3control list-access-points --account-id <ACCOUNT_ID> --bucket "$BUCKET"

# List active IAM Access Analyzer findings for S3 and IAM
aws accessanalyzer list-findings --analyzer-arn <ANALYZER_ARN> --filter '{"status":{"eq":["ACTIVE"]}}'
```

### 4.2 Purging Backdoors & Rotating Leaked Credentials

**[Cloud SecOps]**
1. Delete any unauthorized S3 replication rules, rogue access points, or malicious Event Notifications discovered in 4.1.
2. Delete compromised IAM access keys (`aws iam delete-access-key`) and unauthorized IAM users/roles after **Forensics Lead** confirms CloudTrail archival.
3. Rotate all secrets that may have been stored inside the exposed bucket (API keys, DB passwords, TLS private keys, `.env` files) or associated with the compromised IAM principal via **AWS Secrets Manager** / **Systems Manager Parameter Store**.
4. Confirm CloudTrail and S3 Access Logging configurations on the bucket and account were not tampered with or paused (`aws cloudtrail get-trail-status --name <TRAIL_NAME>`).

---

## Phase 5: Recovery

**Objective:** Safely restore authorized access to the S3 bucket using Infrastructure-as-Code (IaC) golden configurations, verify logging integrity, and monitor continuously to confirm zero unauthorized external reads.

### 5.1 Restoring Authorized Policies & Configurations

**[Cloud SecOps]**
1. Retrieve the last known-good S3 bucket policy and configuration from GitOps / Terraform / CloudFormation state (never re-apply an unverified historical policy).
2. Remove the temporary `EmergencyContainmentDenyAllExceptSecOps` policy (if applied) and apply the validated golden policy enforcing:
   - `aws:SecureTransport = true` (TLS-only access)
   - Explicit least-privilege `Principal` ARNs or `aws:PrincipalOrgID` conditions
   - S3 Public Access Block permanently locked to `true` across all 4 flags.
3. If the bucket serves legitimate public web content via CloudFront, migrate to **CloudFront Origin Access Control (OAC)** so the underlying S3 bucket remains strictly private.
4. Re-enable or rotate any legitimate application IAM roles with clean credentials and verify functional health checks with the **Bucket Owner**.

### 5.2 Verifying Log Integrity & Monitoring for Residual Reads

**[Forensics Lead]**
1. Validate CloudTrail Log File Integrity Validation (`aws cloudtrail validate-logs`) over the incident window to confirm no log tampering occurred.
2. Verify S3 Server Access Logging and CloudTrail Data Events remain active on `$BUCKET`.
3. Monitor Athena / CloudWatch Logs Insights for **24–48 hours post-recovery** to confirm **zero** unauthorized `HTTP 200`/`206` external reads:

```sql
-- Post-Recovery Verification Query: Confirm 0 unauthorized external reads after containment
SELECT
    count(*) AS unauthorized_read_count,
    remoteip,
    httpstatus
FROM s3_access_logs_db.access_logs
WHERE bucket = '<BUCKET_NAME>'
  AND parse_datetime(requestdatetime, 'dd/MMM/yyyy:HH:mm:ss Z') > TIMESTAMP '<RECOVERY_TIME_UTC>'
  AND operation IN ('REST.GET.OBJECT', 'REST.GET.BUCKET', 'REST.HEAD.OBJECT')
  AND requester = '-'
GROUP BY remoteip, httpstatus;
```

**[Incident Commander]** Formally transition incident status from *Active Containment/Recovery* to *Resolved — Monitoring* once **Cloud SecOps** and **Forensics Lead** sign off on policy restoration and zero-read verification.

---

## Phase 6: Post-Incident Activity

**Objective:** Conduct a blameless Post-Incident Review (PIR) within 5 business days, document root cause and timeline, and harden preventative CSPM/SCP guardrails so the failure mode cannot recur.

### 6.1 Lessons Learned Template

```markdown
# Post-Incident Review (PIR): INC-YYYYMMDD-XXXX
- **Incident Title:** Public S3 Bucket Exposure (<BUCKET_NAME>)
- **Severity:** P1 / Critical
- **Incident Commander:** <Name> | **Cloud SecOps:** <Name> | **Forensics Lead:** <Name>
- **Detection Time (TTD):** <UTC> | **Containment Time (TTC):** <UTC> | **Total Exposure Window:** <Duration>
- **Data Impacted:** <Classification, Object Count, Confirmed Exfiltration Yes/No>

## Executive Timeline
| Timestamp (UTC) | Event / Action | Actor |
| :--- | :--- | :--- |
| `YYYY-MM-DDTHH:MM:SSZ` | Initial `PutBucketPolicy` / `PutBucketAcl` | `<Principal>` |
| `YYYY-MM-DDTHH:MM:SSZ` | GuardDuty / EventBridge alert triggered | `Automated` |
| `YYYY-MM-DDTHH:MM:SSZ` | Automated / Manual Public Access Block enforced | `SecOps / Lambda` |
| `YYYY-MM-DDTHH:MM:SSZ` | IAM credentials revoked & forensic logs preserved | `SecOps / Forensics` |
| `YYYY-MM-DDTHH:MM:SSZ` | Golden bucket policy restored & verified | `SecOps` |

## What Went Well
- <e.g., EventBridge + Lambda contained exposure in < 30 seconds>

## What Needs Improvement
- <e.g., Account-level S3 Public Access Block was not enforced via SCP; S3 Data Events were disabled>

## Action Items
| ID | Action Item | Owner | Target Date | Jira/Ticket |
| :--- | :--- | :--- | :--- | :--- |
| AI-1 | Enforce account-level S3 Public Access Block via AWS Config + SCP | Cloud SecOps | YYYY-MM-DD | SEC-101 |
| AI-2 | Enable CloudTrail S3 Data Events on all Confidential/Restricted buckets | Forensics Lead | YYYY-MM-DD | SEC-102 |
```

### 6.2 Root-Cause Analysis (RCA) Matrix

| Root Cause Category | Contributing Factor | Evidence / Finding | Preventative Control |
| :--- | :--- | :--- | :--- |
| **Preventative Guardrail Gap** | Account-level S3 Public Access Block disabled or missing SCP restriction | `DeleteBucketPublicAccessBlock` succeeded | Deploy AWS Organizations SCP denying `s3:PutAccountPublicAccessBlock` (to false) and `s3:DeleteBucketPublicAccessBlock` |
| **Identity & Access (IAM)** | Over-privileged IAM role/user had `s3:PutBucketPolicy` / `s3:PutBucketAcl` | CloudTrail `PutBucketPolicy` from non-CI/CD role | Scope `s3:PutBucketPolicy` and `s3:PutBucketAcl` exclusively to IaC deployment pipelines |
| **IaC / CI/CD Drift** | Manual console/CLI change bypassed Terraform/CloudFormation review | No matching Git commit or Change Request | Enforce drift detection (`terraform plan` / CloudFormation Drift) + OPA/Checkov policy checks |
| **Telemetry / Visibility** | Delayed exfiltration scoping due to missing S3 Access Logs or Data Events | Logs absent or incomplete on bucket | Mandate S3 Server Access Logging + CloudTrail Data Events via Terraform module defaults |

### 6.3 Updating CSPM Baselines & Preventative Guardrails

**[Cloud SecOps]** & **[Incident Commander]** Implement the following permanent baseline updates within 10 business days:

1. **AWS Organizations Service Control Policy (SCP):** Deploy an SCP preventing member accounts from disabling account-level S3 Public Access Block or modifying `PutBucketPublicAccessBlock` except via the Break-Glass Security Role.
2. **AWS Security Hub & AWS Config Conformance Packs:**
   - Enable and enforce `S3.1` (*S3 general purpose buckets should have block public access settings enabled*), `S3.2` (*S3 general purpose buckets should prohibit public read access*), `S3.3` (*prohibit public write access*), and `S3.8` (*bucket-level public access block*).
   - Configure **AWS Config Auto-Remediation** (`AWS-DisableS3BucketPublicReadWrite`) as defense-in-depth alongside the EventBridge/Lambda SOAR engine.
3. **CI/CD Policy-as-Code:** Update Checkov / `cfn-nag` / OPA rules to fail builds containing `"Principal": "*"` without strict VPC/OrgID conditions or missing `PublicAccessBlockConfiguration`.
4. **Chaos / GameDay Validation:** Add this incident scenario to the `simulation/` offline replay suite and schedule a quarterly Tabletop/GameDay exercise to validate TTD (< 1 min) and TTC (< 2 min).
