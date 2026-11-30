# security-feed

A daily security digest, emailed to a list of recipients. A GitHub Actions cron job collects:

- **CISA Known Exploited Vulnerabilities (KEV)**: entries added in the last 24h
- **New CVEs** from the NVD CVE API 2.0, sorted by severity. CVSS ≥ 7.0 get full entries and the rest go in a compact table.
- **Security news** from the RSS/Atom feeds in [`feeds.yaml`](feeds.yaml)

It runs daily at 11:00 UTC. You can also start it by hand from the Actions tab.

## Setup

Add these as **repository secrets** (Settings → Secrets and variables → Actions). The repo is public, so recipients and credentials must never be committed.

| Secret | Required | Example |
|---|---|---|
| `SMTP_HOST` | yes | `smtp.gmail.com` |
| `SMTP_PORT` | no (default 587) | `587` (STARTTLS) or `465` (SSL) |
| `SMTP_USERNAME` | yes | `you@gmail.com` |
| `SMTP_PASSWORD` | yes | Gmail [app password](https://myaccount.google.com/apppasswords) (needs 2FA) |
| `SMTP_FROM` | no (defaults to username) | `Security Digest <you@gmail.com>` |
| `RECIPIENTS` | yes | `a@example.com, b@example.com` (comma-, semicolon-, or newline-separated) |
| `NVD_API_KEY` | recommended | Free key from https://nvd.nist.gov/developers/request-an-api-key (raises rate limits) |

Recipients are BCC'd, so they can't see each other's addresses.

## Usage

- **Test without emailing:** Actions → *Daily security digest* → Run workflow → check *dry run*. Download the `digest-preview` artifact to see the HTML.
- **Change the schedule:** edit the `cron` line in `.github/workflows/daily-digest.yml`.
- **Add/remove news sources or change the CVE threshold:** edit `feeds.yaml`.
- **Run locally:** `pip install -r requirements.txt && python src/digest.py --dry-run`

Note: GitHub disables scheduled workflows in public repos after 60 days with no repository activity. If that happens, re-enable the workflow from the Actions tab.
