# Video explanation script (target: 8–9 minutes)

Read naturally, and pause while navigating. Replace bracketed notes with what you actually see. Do not claim a live AWS test unless you personally complete one with approved credentials. At a steady pace this script plus the screen demonstrations should run longer than seven minutes.

## 0:00–0:55 | Introduction

**Say:** “Hello. My project is SEDA, the S3 Exposure and Data Risk Auditor. It is a small defensive tool that helps an authorized account owner review selected Amazon S3 security settings. S3 access can depend on several layers, including account settings, bucket policies, ACLs, identity permissions, and organization controls. A single setting does not tell the whole story. SEDA gathers a bounded set of configuration evidence and gives a person clear results to review. It is not a penetration test and does not prove that a bucket or object is reachable from the internet.”

**Show:** Repository README and the project website title. Point out the Python scanner and browser showcase.

## 0:55–1:50 | Safety and scope

**Say:** “The scanner is read-only. It does not modify AWS settings, list object keys, or download file contents. Before collection it asks AWS STS for the active identity and compares the account with the 12-digit account ID supplied by the operator. If they do not match, the scan stops. This is an accidental-scope guard, not a replacement for permission. The account owner must approve the scan and its read permissions. A report can include account IDs, bucket names, and security settings, so real reports must be kept private.”

**Show:** The account check in `src/s3check/cli.py` and the warning in `docs/GUIDE.md`. Do not show real credentials, account IDs, or bucket names.

## 1:50–2:55 | Architecture and two ways to use it

**Say:** “There are two parts. The command-line scanner uses boto3 and the operator's AWS profile. It checks identity with STS, reads account-level settings with S3 Control, then collects selected bucket configuration with S3. It writes JSON and can also create a self-contained HTML report. The public project site is static and always uses synthetic example findings. It does not hold AWS credentials. For an optional real scan from that site, a person must clone the repository and start the small API on their own computer. The API binds only to localhost and uses that person's local AWS profile. So hosting the page does not make a shared cloud scanner.”

**Show:** The architecture section on the page and the API security notes in `docs/API.md`. If you have an approved profile and have verified the setup, briefly show the local service running; otherwise show the instructions only.

## 2:55–4:10 | What the scanner checks

**Say:** “At account and bucket level, SEDA checks the four S3 Block Public Access controls. It asks AWS for the bucket-policy public-status signal, checks Object Ownership and global-group ACL grants, and records whether default encryption, versioning, and server access logging are configured. These are specific signals, not a complete authorization analysis. Encryption, versioning, and logging are storage-hygiene and recovery or audit signals; their absence does not by itself mean a bucket is public. SEDA does not fetch and evaluate every policy statement, identity policy, access point, network endpoint policy, or organization-level control. That is why it presents caveats and should be used alongside AWS-native tools and human review.”

**Show:** The check descriptions in `docs/rules.md` or the feature cards on the website. Explain one example in your own words, such as why all four Block Public Access flags matter.

## 4:10–5:20 | Findings and the public demo

**Say:** “Each finding includes a status, severity, evidence, and a recommendation. PASS means this one check met its narrow expected condition; it does not certify the entire bucket. REVIEW means someone should judge whether the configuration matches the workload. UNKNOWN means the tool could not collect enough evidence, often because of a missing permission. Unknown must not be treated as safe. NOT APPLICABLE means that check does not apply, for example ACL review when Bucket owner enforced disables ACLs.”

**Show:** On the public site, filter the synthetic example records and open an evidence card. Say explicitly: “These records are invented examples. They are not from my AWS account.” If you have completed an authorized live scan, show only a redacted local report and say exactly what account and scope were approved without revealing identifiers. Otherwise, do not imply that the live panel produced results.

## 5:20–6:20 | Optional live-scan design

**Say:** “The optional browser integration is deliberately local-first. The website sends only the expected account ID and a temporary local access token to the backend on 127.0.0.1. It never asks for AWS keys. The backend reads the profile already configured on that computer, allows only an explicit website-origin list, and does not save reports. The response is visible in the browser session, and downloading it is optional. Anyone who wants to use this feature must install the project, configure their own approved AWS profile, and start the service themselves. The public static site alone cannot scan AWS.”

**Show:** The optional live panel and the setup section in `docs/GUIDE.md`. If you demonstrate it, use your own approved lab only and avoid showing the token or unredacted report in the recording.

## 6:20–7:15 | Tests

**Say:** “The automated tests use mocked AWS clients and local API logic, so they do not call AWS or need an AWS account. They cover bucket-list pagination, ACL and missing-setting findings, Bucket owner enforced behavior, stopping on account mismatch before S3 collection, report summaries, HTML escaping, output files, API token validation, account-ID validation, the configured local profile, and rejecting concurrent scans. These tests check repeatable code paths. They do not prove behavior against every AWS response, and a real account test has not been performed unless I show one now.”

**Show:** Run `python -m unittest discover -s tests -v` from the project folder and show the actual result. Do not edit or stage the test output as if it were an AWS report.

## 7:15–8:25 | Limitations, references, and conclusion

**Say:** “The main limitation is coverage: configuration observations are not proof of reachability, exploitability, or past data access. The tool does not read object contents and is not a replacement for IAM Access Analyzer or a broader posture assessment. I used AWS S3 security documentation for the rules and NCC Group ScoutSuite as a reference for API-based cloud posture collection and reporting patterns; this remains a standalone student project. My next steps would be to use a dedicated approved lab account, validate permissions and findings with the account owner, and compare results with AWS-native analysis. To summarize, SEDA offers a focused, read-only, explainable starting point. The website demo is safe synthetic data, while real scans are opt-in and run with the user's own local authorization. Thank you.”

**Show:** Reference links, the repository overview, and the hosted project page if it has been published. Leave the final slide on the repository and site URLs. The target pacing is approximately 8–9 minutes; rehearse with a timer and do not rush the demonstrations.
