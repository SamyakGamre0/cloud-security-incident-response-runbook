# Manual Intervention Guide: Automated Remediation Fallback & Emergency Containment

| Metadata Field | Value |
| :--- | :--- |
| **Document ID** | `IR-AWS-MANUAL-001` |
| **Framework Alignment** | NIST SP 800-61 Rev. 2 (Containment & Analysis Fallback) |
| **Scope** | Manual Break-Glass Procedures when EventBridge/Lambda SOAR Automation Fails |
| **Required Privilege** | `SecOpsBreakGlassAdminRole` / `IncidentCommanderRole` (MFA-enforced) |
| **SLA** | Initiate manual fallback within **5 minutes** of Lambda failure / DLQ alert |

---

## 1. When to Trigger Manual Intervention

Execute this guide immediately whenever an automated remediation playbook (`S3RemediationLambda` or `SGRemediationLambda`) fails, stalls, or emits an error alert:

| Failure Mode | Symptom / CloudWatch Indicator | Root Cause | Immediate Operator Action |
| :--- | :--- | :--- | :--- |
| **AWS API Throttling** | `ClientError: Throttling` / `SlowDown` / `RequestLimitExceeded` in Lambda logs | Concurrent mass-drift event or automated scanner exhausting regional API rate limits | Execute single-target manual CLI containment; request temporary service quota increase if widespread |
| **Lambda Timeout** | `Task timed out after 30.00 seconds` | Large S3 bucket policy audit, downstream STS/EC2 API latency, or VPC NAT egress timeout | Run manual containment directly from an authenticated SecOps bastion / AWS CloudShell |
| **IAM Permissions Boundary / SCP Block** | `AccessDenied` on `s3:PutBucketPublicAccessBlock` or `ec2:RevokeSecurityGroupIngress` | `LambdaSecurityRemediationRole` constrained by an org SCP or IAM Permissions Boundary | Assume `SecOpsBreakGlassAdminRole` (exempt from boundary) and apply containment manually |
| **EventBridge / DLQ Delivery Failure** | Messages accumulating in Remediation SQS Dead-Letter Queue (DLQ) | Malformed CloudTrail payload, missing parameter, or Lambda reserved concurrency `0` | Inspect raw event JSON in DLQ and execute corresponding manual procedure below |
| **Dry-Run Left Enabled in Prod** | Alert banner contains `[DRY-RUN]` during an active P1 incident | `DRY_RUN=true` environment flag left active on Lambda function | Perform manual containment immediately, then set `DRY_RUN=false` via IaC/Console |

> [!CAUTION]
> **Always preserve forensic evidence before mutating state** unless active mass exfiltration is confirmed. Export the existing bucket policy, ACL, and Security Group JSON to your encrypted incident workspace prior to overwriting.

---

## 2. Force S3 Account-Level Block Public Access

Use this procedure to instantly lock down **every S3 bucket in the AWS account** (preventing new public ACLs/policies and ignoring existing public grants across the entire account).

> [!WARNING]
> Account-level Public Access Block overrides individual bucket settings. Verify with the **Incident Commander** before applying if the account hosts intentionally public static website buckets.

### Option A: AWS CLI (Preferred — Fastest)

```bash
# 1. Verify current account-level S3 Public Access Block state
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
aws s3control get-public-access-block --account-id "$ACCOUNT_ID"

# 2. Force all four account-level Public Access Block flags to TRUE
aws s3control put-public-access-block \
  --account-id "$ACCOUNT_ID" \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# 3. Verify enforcement succeeded
aws s3control get-public-access-block --account-id "$ACCOUNT_ID"
```

*If only a single bucket must be isolated (without impacting other buckets in the account):*

```bash
BUCKET="<COMPROMISED_BUCKET_NAME>"
aws s3api get-bucket-policy --bucket "$BUCKET" > "./evidence_${BUCKET}_policy.json" 2>/dev/null || true
aws s3api put-public-access-block \
  --bucket "$BUCKET" \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
aws s3api delete-bucket-policy --bucket "$BUCKET"
```

### Option B: AWS Management Console

1. Sign in to the **AWS Management Console** using `SecOpsBreakGlassAdminRole`.
2. Navigate to **Amazon S3** → left sidebar **Block Public Access settings for this account**.
3. Click **Edit**.
4. Check **Block all public access** (confirming all 4 sub-options are checked):
   - `Block public access to buckets and objects granted through new access control lists (ACLs)`
   - `Block public access to buckets and objects granted through any access control lists (ACLs)`
   - `Block public access to buckets and objects granted through new public bucket or access point policies`
   - `Block public and cross-account access to buckets and objects through any public bucket or access point policies`
5. Click **Save changes**, type `confirm`, and click **Confirm**.

---

## 3. Export and Query CloudTrail Logs with AWS Athena (Exfiltration Tracing)

Use this procedure to trace unauthorized `GetObject`, `ListObjectsV2`, `PutBucketPolicy`, and lateral movement activity across historical CloudTrail logs.

### 3.1 Export CloudTrail Logs for Offline Forensics (AWS CLI)

```bash
TRAIL_BUCKET="<CLOUDTRAIL_ARCHIVE_BUCKET>"
INCIDENT_DATE="2026/12/09"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
REGION="us-east-1"

# Sync CloudTrail log files for the incident window to a local forensic working directory
mkdir -p ./forensics_cloudtrail
aws s3 sync \
  "s3://${TRAIL_BUCKET}/AWSLogs/${ACCOUNT_ID}/CloudTrail/${REGION}/${INCIDENT_DATE}/" \
  ./forensics_cloudtrail/

# Validate CloudTrail SHA-256 log integrity over the incident window
aws cloudtrail validate-logs \
  --trail-arn "arn:aws:cloudtrail:${REGION}:${ACCOUNT_ID}:trail/<TRAIL_NAME>" \
  --start-time "2026-12-09T00:00:00Z" \
  --end-time "2026-12-09T23:59:59Z"
```

### 3.2 Create / Query CloudTrail Table in Amazon Athena

#### Console Setup (If Athena Table Does Not Yet Exist)

1. Open **CloudTrail** → **Event history** → **Create Athena table**.
2. Select the S3 bucket storing your organization/account CloudTrail logs and click **Create table**.
3. Open **Amazon Athena** → **Query editor** and select the `default` (or `security_forensics`) database.

#### Trace S3 Policy Drift & Object Exfiltration (Athena SQL & CLI)

Save the following SQL as `athena_trace_exfiltration.sql` or paste directly into the Athena Query Editor:

```sql
SELECT
    eventtime,
    eventname,
    eventsource,
    useridentity.type AS identity_type,
    useridentity.arn AS principal_arn,
    sourceipaddress,
    useragent,
    json_extract_scalar(requestparameters, '$.bucketName') AS bucket_name,
    json_extract_scalar(requestparameters, '$.key') AS object_key,
    errorcode
FROM cloudtrail_logs
WHERE eventtime >= '2026-12-09T00:00:00Z'
  AND eventsource = 's3.amazonaws.com'
  AND (
      eventname IN ('PutBucketPolicy', 'PutBucketAcl', 'PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock')
      OR (
          eventname IN ('GetObject', 'ListObjects', 'ListObjectsV2', 'CopyObject')
          AND json_extract_scalar(requestparameters, '$.bucketName') = '<COMPROMISED_BUCKET_NAME>'
      )
  )
ORDER BY eventtime ASC;
```

*Run the query via AWS CLI and export results to CSV:*

```bash
QUERY_ID=$(aws athena start-query-execution \
  --query-string "$(cat athena_trace_exfiltration.sql)" \
  --query-execution-context Database=security_forensics \
  --result-configuration OutputLocation="s3://<ATHENA_RESULTS_BUCKET>/ir-queries/" \
  --query QueryExecutionId --output text)

# Poll until SUCCEEDED, then download results
aws athena get-query-execution --query-execution-id "$QUERY_ID" --query 'QueryExecution.Status.State'
aws athena get-query-results --query-execution-id "$QUERY_ID" --output json > ./forensics_athena_results.json
```

---

## 4. Apply Emergency IAM Deny Policies

When an IAM User or Role is actively executing unauthorized API calls, immediately attach an explicit `DenyAll` policy (`AWSDenyAll` or a dedicated IR Quarantine Policy). Explicit `Deny` overrides every `Allow` statement in AWS IAM.

### 4.1 AWS CLI — Attach Managed `AWSDenyAll` Policy to Compromised IAM User

```bash
SUSPECT_USER="<COMPROMISED_IAM_USER>"

# 1. Attach the AWS-managed AWSDenyAll policy (ARN: arn:aws:iam::aws:policy/AWSDenyAll)
aws iam attach-user-policy \
  --user-name "$SUSPECT_USER" \
  --policy-arn "arn:aws:iam::aws:policy/AWSDenyAll"

# 2. Deactivate all active access keys for the user (preserve key IDs for audit)
for KEY_ID in $(aws iam list-access-keys --user-name "$SUSPECT_USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
  aws iam update-access-key \
    --user-name "$SUSPECT_USER" \
    --access-key-id "$KEY_ID" \
    --status Inactive
done

# 3. Verify attached policies
aws iam list-attached-user-policies --user-name "$SUSPECT_USER"
```

*For a compromised IAM Role:*

```bash
SUSPECT_ROLE="<COMPROMISED_IAM_ROLE>"

aws iam attach-role-policy \
  --role-name "$SUSPECT_ROLE" \
  --policy-arn "arn:aws:iam::aws:policy/AWSDenyAll"
```

### 4.2 AWS Management Console

1. Navigate to **IAM** → **Users** (or **Roles**) → select `<COMPROMISED_PRINCIPAL>`.
2. On the **Permissions** tab, click **Add permissions** → **Attach policies directly**.
3. Search for `AWSDenyAll`, select it, and click **Add permissions**.
4. For IAM Users, open **Security credentials** → **Access keys** → click **Actions** → **Deactivate** for every active key.

---

## 5. Revoke Active STS Temporary Tokens for Compromised Roles

Attaching `AWSDenyAll` blocks future actions, and applying a timestamp-based `aws:TokenIssueTime` revocation policy immediately invalidates **all currently active STS temporary sessions** (including federated SSO, EC2 instance profile, and `AssumeRole` credentials issued before the revocation timestamp).

### 5.1 AWS CLI — Timestamp Session Revocation

```bash
SUSPECT_ROLE="<COMPROMISED_IAM_ROLE>"
REVOCATION_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

cat << EOF > revoke_sts_sessions.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSRevokeOlderSessions",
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

aws iam put-role-policy \
  --role-name "$SUSPECT_ROLE" \
  --policy-name "EmergencyRevokeOlderSessions" \
  --policy-document file://revoke_sts_sessions.json

# Confirm inline revocation policy is active
aws iam get-role-policy \
  --role-name "$SUSPECT_ROLE" \
  --policy-name "EmergencyRevokeOlderSessions"
```

### 5.2 AWS Management Console (One-Click Session Revocation)

1. Navigate to **IAM** → **Roles** → select `<COMPROMISED_IAM_ROLE>`.
2. Click the **Revoke sessions** tab.
3. Click **Revoke active sessions** → confirm **Revoke active sessions**.
   *(AWS automatically creates and attaches the `AWSRevokeOlderSessions` inline policy with the current UTC timestamp.)*

---

## 6. Manual Security Group Containment (If `SGRemediationLambda` Fails)

```bash
SG_ID="<COMPROMISED_SG_ID>"

# Inspect offending 0.0.0.0/0 rules
aws ec2 describe-security-groups --group-ids "$SG_ID" --output json > "./evidence_${SG_ID}.json"

# Revoke SSH (22), RDP (3389), or All Traffic (-1) open to 0.0.0.0/0
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 || true
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 3389 --cidr 0.0.0.0/0 || true
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol -1 --cidr 0.0.0.0/0 || true
```

---

## 7. Escalation Chain & Emergency Contact Matrix

### Escalation Tier Flow

1. **Tier 1 — Cloud SecOps On-Call (T+0 to T+15 min):** Acknowledges alert, verifies automated remediation failure, executes manual containment (Sections 2, 4, 5, 6).
2. **Tier 2 — Incident Commander & Forensics Lead (T+10 min):** Opens P1 War Room bridge, initiates CloudTrail/Athena exfiltration analysis (Section 3), tracks containment SLA.
3. **Tier 3 — CISO / Legal / DPO / Executive Leadership (T+30 min if Restricted/PII exposed):** Initiates regulatory disclosure assessment, external forensics retainer, and customer communications.

### Emergency Contact Matrix

| Role / Team | Primary Channel | Escalation / PagerDuty Alias | SLA |
| :--- | :--- | :--- | :--- |
| **Cloud SecOps On-Call** | `#secops-ir-warroom` (Slack) | `pd-cloud-secops-p1` | 5 minutes |
| **Incident Commander (IC)** | P1 Bridge (`zoom://ir-bridge-p1`) | `pd-incident-commander` | 10 minutes |
| **Forensics Lead** | `#secops-forensics` (Slack) | `pd-dfir-lead` | 15 minutes |
| **AWS Enterprise Support (TAM / Security)** | AWS Support Portal (Severity: *Production System Down*) | `aws-tam-emergency@company.example` | 15 minutes |
| **Data Protection Officer (DPO) / Legal** | Encrypted Legal Hotline | `legal-privacy-incident@company.example` | 30 minutes |
| **VP of Engineering / CISO** | Executive Incident Bridge | `ciso-escalation@company.example` | 30 minutes |
