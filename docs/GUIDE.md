# Beginner's Guide

## What you are building

This project is a small defensive inspection tool for authorized S3 accounts. S3 access is controlled by several layers, so the scanner gathers settings and points out combinations worth reviewing. It is a posture review, not a penetration test and not proof that a stranger can read a particular object.

The prototype currently checks account and bucket Block Public Access, AWS's bucket-policy public-status classification, bucket ownership/ACL grants, encryption, versioning, and logging configuration. The latter three produce low-severity hygiene findings and are not treated as proof of exposure. It never lists or downloads objects. It now requires an expected account ID and refuses to proceed if the active credentials belong to another account.

## Why the project documents exist

- **PRD** defines the problem, user, boundaries, and what “done” means.
- **Architecture** explains how data flows and which part owns collection, rules, and reporting.
- **Rules** is the security contract: what each check means, its evidence, and its limits.
- **Phases** keeps the internship-sized work sequenced and reviewable.
- **Design** describes what a person sees when running the tool and reading findings.
- **Memory** preserves decisions and open questions across sessions. It is optional for tiny work, useful when the project spans weeks or supervisor feedback.

Together these are lightweight substitutes for a large formal specification. Keep them short and update them when the supervisor changes scope.

## Suggested setup

1. Ask your supervisor for a dedicated lab account or explicitly approved AWS account and role.
2. Install Python 3.11 or later and AWS CLI v2 locally.
3. Configure the approved role using the company's normal SSO/profile process. Do not paste credentials into source files or chat.
4. Create and activate a virtual environment, then from this project folder run `python -m pip install -e .`.
5. Run `s3check scan --profile internship-lab --expected-account 123456789012 --output report.json --html-output report.html` (replace profile and account ID with approved values; the HTML option is optional).
6. The tool compares STS caller identity to the expected account and stops before S3 collection on a mismatch.
7. Confirm the account ID and caller ARN in the report before sharing it. Store the report as sensitive configuration data.

The current prototype expects standard AWS credentials and permissions. Its API permissions should be reviewed by the account owner and narrowed to the approved account before use. Do not run it against a personal, employer, or third-party account without explicit authorization. See [`AWS_PERMISSIONS.md`](AWS_PERMISSIONS.md).

## Optional real scan from the public website

The public website is still static and its demo findings remain synthetic. The live-scan panel works only when the person using it starts this project's backend on their own computer. That backend uses their own AWS CLI profile; AWS credentials are never entered into the page. Therefore you can publish the site freely, but each person who wants a real scan must clone the repository and follow these steps on their own computer. There is no shared hosted scanner or shared account.

1. Install AWS CLI v2 and Python 3.11 or later. Configure a named profile using your organization's approved SSO process. Do not create long-lived access keys for this project.
2. In PowerShell, open the repository folder and run `python -m pip install -e .`.
3. Set the exact website origin. For GitHub Pages, the origin is only `https://USERNAME.github.io` (no repository path). For a custom domain, use its `https://` origin. To preview locally, open a second PowerShell window in the project folder, run `python -m http.server 8000 --directory docs`, and use `http://localhost:8000` as the origin.

   ```powershell
   $env:SEDA_ALLOWED_ORIGINS = "https://USERNAME.github.io"
   $env:SEDA_AWS_PROFILE = "approved-readonly"
   python -m s3check.server
   ```

4. Keep the backend terminal open. It prints a random local access token. Paste that token into the live-scan panel on the website. Do not share it. The backend is bound to `127.0.0.1` only; do not change it to `0.0.0.0` or expose port 8765 through a firewall/router. The token is generated each time the service starts.
5. Enter the account ID approved for your scan. Confirm locally with `aws sts get-caller-identity --profile approved-readonly` if you need to verify which account the profile uses. Click **Run real scan** only after authorization.
6. Findings are returned to the same browser session and are not saved by the backend. A download is optional; downloaded reports contain sensitive account/bucket metadata and should stay private. Close the backend terminal when finished.

If the site reports a connection failure, confirm the backend is running, the page's exact origin is in `SEDA_ALLOWED_ORIGINS`, and the expected account is 12 digits. A CORS origin is a scheme + host + optional port, not a path. In current Chrome, a secure hosted page may also prompt for permission to contact a local service; allow that only when you initiated the scan from the trusted project site. Some browsers may block this local-bridge design, in which case use the CLI directly. The local token is not an AWS credential and does not grant AWS access by itself. AWS authorization still comes from the local profile's IAM permissions. For a live AWS test, use only a dedicated approved lab; the automated test suite uses mocks and does not require AWS.

## What happens during a scan

1. The tool asks AWS STS who the current identity is, compares it with `--expected-account`, and stops if they differ.
2. It retrieves account-level public access block settings and lists bucket names.
3. For each bucket it asks for relevant configuration: Block Public Access, policy public status, ownership controls, ACL, default encryption, versioning, and server access logging.
4. It records a check as collected, not configured, not applicable, or unknown if AWS denied the request.
5. It writes a local JSON report and, when requested, a self-contained HTML view of that same report. No configuration is changed and no object keys or contents are fetched.

## “ACL” versus “IAM access”

These terms describe different parts of the access picture:

- **S3 ACL:** a legacy resource-level grant attached to a bucket or object, often to a predefined group or canonical AWS account. New buckets commonly use Bucket owner enforced ownership, which disables ACLs.
- **Bucket/access-point policy:** a resource policy that grants access to principals or the public group.
- **IAM identity policy:** permissions attached to an IAM user or role. Seeing a role's policy is not the same as proving that it can access a particular bucket; other policies and conditions apply.
- **Access path:** an evidence-backed relationship between a principal and bucket through a policy/ACL/access point. AWS IAM Access Analyzer can analyze supported access relationships; SEDA should present that finding and its scope rather than attempt to use the permission.

Thus “show me which users can reach this bucket” is broader than checking an S3 ACL. It requires identity policies and their interactions, or an AWS analyzer result. The initial prototype checks bucket-side configuration; access-path correlation is a planned feature.

## How to read a result

- **PASS** means the specific setting was collected and met that check's expectation. It is not a guarantee that the whole bucket is secure.
- **REVIEW** means a risky pattern or exception deserves a human decision.
- **FAIL** is reserved for strong evidence of a documented risky condition; the current prototype is conservative and generally asks for review instead of claiming confirmed exposure.
- **UNKNOWN** means the tool could not collect enough evidence. Treat it as a coverage gap, not as safe.
- **NOT_APPLICABLE** means that check does not apply, such as ACL review when ACLs are disabled through Bucket owner enforced ownership.

AWS Block Public Access has four independent flags: block public ACLs, ignore public ACLs, block public bucket policies, and restrict public buckets. AWS evaluates the most restrictive applicable combination of organization, account, bucket, and access point settings. A public-looking policy may therefore be mitigated by a broader control. Conversely, this prototype may not have visibility into every organization or access point control. AWS IAM Access Analyzer can provide its own external-access findings, and SEDA should display their evidence rather than claim it has reproduced AWS's complete authorization analysis. Validate findings with the account owner before making changes.

## First internship milestone

Before adding features, walk your supervisor through the scope and get answers to:

- Is the expected deliverable a standalone S3 tool or a contribution to ScoutSuite?
- Which account, role, and scan window are approved?
- Is configuration-only analysis enough, or is data classification expected? If classification means inspecting object data, that is a separate scope and requires explicit authorization and privacy safeguards.
- What should the demo show, and what report format is required?

Then build confidence in small steps: understand the rules, review the AWS read-only permissions, try a lab configuration, compare the same account with ScoutSuite or Trivy, and explain any differences. For sensitive-data classification, ask whether approved Macie results can be used; the tool should report only aggregate classification results, not inspect/download object contents itself. Do not begin by scanning public bucket names or opening objects.

## Known prototype limitations

- It is an early implementation and has not yet been validated against a real lab account or ScoutSuite.
- It does not yet analyze raw policy statements, import Access Analyzer, or simulate full AWS authorization. It uses the AWS bucket policy-status signal.
- It does not inspect access point policies, organization-level policy details, IAM identity policies, VPC endpoint policies, or object-level permissions.
- It reports configuration observations, not actual reachability, exploitability, or data classification.
- Optional hygiene settings are collected but their evidence presentation and rules need refinement.
- Permission-denied responses become unknown, but API coverage should be reviewed before relying on a clean-looking report.
- The local HTML report displays existing scan findings; it does not add checks. The public showcase uses synthetic examples. Its optional live-scan panel requires the operator's local API and AWS profile; the hosted page itself has no AWS credentials or hosted scanner.

## Why the reference tools matter

ScoutSuite and Trivy are useful baselines for configuration collection and rule/report patterns. AWS IAM Access Analyzer is the stronger source for AWS-generated external-access findings and selected internal access paths. Amazon Macie can supply sensitive-data discovery results, but its analysis is a separate AWS service operation that needs the account owner's approval. MinIO may exercise compatible S3 API calls locally, but the linked repository is archived and it cannot represent AWS IAM/BPA/Access Analyzer/Macie behavior. The comparison is documented in [`COMPETITIVE_ANALYSIS.md`](COMPETITIVE_ANALYSIS.md).
