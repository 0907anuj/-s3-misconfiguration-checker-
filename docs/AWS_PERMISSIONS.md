# AWS Permission Plan

## Rules

- Use a dedicated, supervisor-approved role in an isolated account.
- Grant only the read actions required by enabled checks; do not attach broad administrator access.
- No `s3:GetObject`, `s3:ListBucket`, write, delete, ACL update, policy update, role-assumption, or remediation permission is needed for the MVP.
- `sts:GetCallerIdentity` is used to identify the caller. Do not store credentials.
- Review exact action/resource support with the AWS account owner before use; this document is a draft, not an attach-ready IAM policy.

## Current prototype API-to-action map

| API operation used | IAM action (draft) | Scope note |
|---|---|---|
| STS `GetCallerIdentity` | No permission required by AWS for this call | Identity only. |
| S3 `ListBuckets` | `s3:ListAllMyBuckets` | Account-wide listing; resource scoping is limited. |
| S3 Control `GetPublicAccessBlock` with account ID | `s3:GetAccountPublicAccessBlock` | Account-level setting; use the S3 Control client, not the S3 client. |
| S3 `GetPublicAccessBlock` with bucket | `s3:GetBucketPublicAccessBlock` | Bucket ARN. |
| S3 `GetBucketPolicyStatus` | `s3:GetBucketPolicyStatus` | Bucket ARN. |
| S3 `GetBucketOwnershipControls` | `s3:GetBucketOwnershipControls` | Bucket ARN. |
| S3 `GetBucketAcl` | `s3:GetBucketAcl` | Bucket ARN. |
| S3 `GetBucketEncryption` | `s3:GetEncryptionConfiguration` | Bucket ARN. |
| S3 `GetBucketVersioning` | `s3:GetBucketVersioning` | Bucket ARN. |
| S3 `GetBucketLogging` | `s3:GetBucketLogging` | Bucket ARN. |

The prototype does not currently call `GetBucketPolicy`; add `s3:GetBucketPolicy` only if policy statement evidence is approved and implemented. Access Analyzer and Macie permissions are deferred and must be separately reviewed; do not grant them preemptively.

## Validation before a live scan

Have the account owner validate the role against the final API call list and inspect CloudTrail or equivalent audit evidence during the lab run. Confirm the scanner makes no object reads or writes. A permission failure must be reported as unknown coverage, not worked around by using a more privileged identity.
