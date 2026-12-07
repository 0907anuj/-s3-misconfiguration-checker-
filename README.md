# S3 Exposure & Data Risk Auditor

A read-only tool for reviewing selected S3 configuration in an AWS account you are authorized to assess. Working name: SEDA. It reports configuration evidence and review guidance; it does not read object contents or change AWS settings. The public showcase uses synthetic data. An optional loopback-only API lets each visitor run a real scan from their own computer using their own AWS CLI credentials.

## Status

This is an early prototype that uses read-only AWS APIs for a configuration inventory. Automated tests use mocked clients; it has not been validated against a real AWS account. Review the [`user guide`](docs/GUIDE.md) before use. The public site's sample records are synthetic. Its optional live-scan panel only talks to a local backend started by the visitor; the static host has no AWS credentials and no hosted scanner.

## Project documents

- [`docs/GUIDE.md`](docs/GUIDE.md): setup, safe use, findings, and next steps.
- [`docs/architecture.md`](docs/architecture.md): components and data flow.
- [`docs/rules.md`](docs/rules.md): initial checks and how to interpret them.
- [`docs/API.md`](docs/API.md): local API endpoints and authentication.
- [`docs/AWS_PERMISSIONS.md`](docs/AWS_PERMISSIONS.md): least-privilege permission map.
- [`docs/VIDEO_WALKTHROUGH.md`](docs/VIDEO_WALKTHROUGH.md): timed script outline for an explanation longer than seven minutes.
- [`docs/GITHUB_AND_DRIVE_SUBMISSION.md`](docs/GITHUB_AND_DRIVE_SUBMISSION.md): publishing and submission guidance.

## Run locally

Use only an account you own or are explicitly authorized to assess. Install in a virtual environment with `python -m pip install -e .`, then run `s3check scan --profile internship-lab --expected-account 123456789012 --output report.json --html-output report.html` with your approved 12-digit account ID. For the optional website integration, see [`docs/GUIDE.md`](docs/GUIDE.md#optional-real-scan-from-the-public-website). The scanner checks caller identity before S3 collection. Keep reports private: they can contain account IDs, bucket names, caller identity, and security configuration.

## Project showcase

Open [`docs/index.html`](docs/index.html) locally, or publish the `docs/` folder through GitHub Pages or Netlify. GitHub Pages deployment is configured in the repository workflow; Netlify can publish `docs/` as its static directory. See [`docs/GITHUB_AND_DRIVE_SUBMISSION.md`](docs/GITHUB_AND_DRIVE_SUBMISSION.md) for setup. The public site is a project explanation and synthetic demo. Its optional real-scan panel requires the visitor to start the local backend and configure their browser-origin allowlist.

## Test locally

From the project directory, run:

```text
$env:PYTHONPATH="src"
python -m pip install -e ".[test]"
python -m unittest discover -s tests -v
python -m compileall -q src
```

The optional `test` extra installs the HTTP client used to exercise API routes. The tests use mocked AWS clients and local API logic; they do not contact AWS.

## References

- [ScoutSuite](https://github.com/nccgroup/ScoutSuite) — reference for API-based cloud posture collection and findings presentation.
- [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [S3 security best practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

## Security note

The web page never receives AWS credentials. The local API binds only to `127.0.0.1`, requires a random startup token, restricts browser origins to an explicit allowlist, and scans with the user's locally configured AWS profile/default credential chain. A static host cannot run this backend; each visitor who wants real data must clone the repository, install it, configure their own approved AWS credentials, and start the local service. Never deploy this API on a public interface or add AWS keys to the website.
