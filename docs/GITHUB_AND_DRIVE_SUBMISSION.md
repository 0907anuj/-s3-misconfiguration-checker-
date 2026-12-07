# GitHub, website, and Drive hand-in guide

## What to submit

These links serve different purposes:

1. **GitHub repository:** source code, tests, and project documentation.
2. **GitHub Pages website:** a public-facing explanation and interactive synthetic demo. The page itself has no hosted backend or AWS credentials. Its optional live-scan panel can contact a visitor's own localhost backend after that person installs the repository and authorizes the site's exact origin.
3. **Google Drive folder:** your presentation video and final report PDF. Put a small `Submission links.txt` in this folder with the repository and website URLs.

If your form has separate fields, use the repository link for source, the Pages link for the demo site, and the Drive folder link for the video/report. If it has only one Drive-link field, share the Drive folder and include both GitHub URLs in the links text file. Do not upload a live AWS scan report unless your supervisor explicitly permits it and you have removed identifying details.

## Before publishing

- Confirm with your trainer that a public repository/site is allowed. If uncertain, create a **private** repository; GitHub Pages availability for private repositories depends on account/plan settings.
- Review the files you plan to publish. Do not commit credentials, `.env` files, AWS profiles, account identifiers, real bucket names, or unredacted scan reports.
- Keep the root `.gitignore` in place. It ignores common local secrets, virtual environments, and generated scan reports.
- The `docs/` site uses invented sample data only. Never replace those fixtures with real scan results for a public demo.

## Create the GitHub repository and push

1. Sign in to GitHub and create a new repository, for example `s3-misconfiguration-checker`. Choose private if the project is not approved for public release. Do not initialize it with a README, license, or `.gitignore`; this folder already has project files.
2. Open PowerShell in the project folder (the one containing `pyproject.toml` and `README.md`).
3. Review the files before the first commit:

   ```powershell
   git status --short
   git add --dry-run .
   ```

   If any report, credentials, or unrelated files appear, stop and remove them from the staging selection before proceeding.

4. Initialize and push (replace the URL with the repository URL GitHub shows you):

   ```powershell
   git init
   git branch -M main
   git add README.md AGENTS.md PROJECT_PROPOSAL.md SUBMISSION_REPORT.md pyproject.toml src tests docs .github .gitignore
   git status --short
   git commit -m "Prepare S3 checker submission"
   git remote add origin https://github.com/YOUR-USERNAME/s3-misconfiguration-checker.git
   git push -u origin main
   ```

5. If Git says the `.github` or `.gitignore` path does not exist, check that the corresponding files have been created in the project folder before adding them. The final status review is important: confirm no local report or secret is staged.

## Publish the static site with GitHub Pages

1. Open the repository on GitHub, then go to **Settings → Pages**.
2. Under **Build and deployment**, choose **GitHub Actions** as the source.
3. The workflow at `.github/workflows/pages.yml` deploys the `docs/` folder when changes are pushed to `main`, or when manually started from the Actions tab.
4. Open the repository's **Actions** tab and wait for “Deploy static project site” to complete successfully.
5. Return to **Settings → Pages** to copy the published URL. It normally resembles `https://YOUR-USERNAME.github.io/s3-misconfiguration-checker/`.
6. Open the URL in a private/incognito window and check the navigation, interactive filters, copy-command button, mobile layout, synthetic-data warnings, and that the live panel clearly says a local backend is required. Do not publish or configure a shared AWS scanner for this student submission.
7. If you want to demonstrate the optional real-scan integration, configure `SEDA_ALLOWED_ORIGINS` on your own computer to the Pages origin (`https://USERNAME.github.io`, with no repository path), then start the backend as described in [`GUIDE.md`](GUIDE.md#optional-real-scan-from-the-public-website). No AWS secret or scan result belongs in the Pages repository. Other visitors use the same public page but must run their own local backend and have their own approved AWS credentials.

If this workflow is not running automatically, first confirm the default branch is `main`, Pages source is set to GitHub Actions, and the workflow file is present in the pushed branch. The site host needs no backend or AWS credentials; its optional live panel contacts only a visitor's localhost backend when that visitor starts it.

## Upload the video and report to Google Drive

1. Record and export your explanation video. Aim for about **8 to 9 minutes** so small edits do not take it below the required seven minutes. Use the sequence in [`VIDEO_WALKTHROUGH.md`](VIDEO_WALKTHROUGH.md).
2. Create a Drive folder such as `S3 Checker Submission` and add the final video, final PDF report, and a text file containing the two GitHub links.
3. In Drive, right-click the folder and choose **Share**. Set **General access** to **Anyone with the link – Viewer** only if the school/form permits public link sharing. Otherwise use the specific account or audience the trainer provided.
4. Copy the **folder** link and test it in a private/incognito window or ask a trusted recipient to confirm access. Do not use Editor access for evaluators.
5. Submit the Drive folder link and, where the form allows, include the repository and Pages links in their own fields too.

## What to say honestly in the video

The automated tests use mocked AWS APIs and do not require AWS. Unless you personally run an approved scan, say that no live AWS validation was performed. The website's sample is synthetic. Distinguish configuration checks from complete AWS authorization analysis, and explain that the optional live panel talks only to a backend the individual visitor runs locally.
