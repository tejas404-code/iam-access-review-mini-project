# IAM Access Review Mini Project

A small, practical IAM-focused project that scans a user access export and flags common access review issues.

## What it does

This project reads a CSV of user accounts and identifies:

- Over-privileged users
- Inactive accounts that still have access
- Dormant admin accounts
- Accounts with MFA disabled
- Shared or suspicious usernames
- Terminated users with active access

It then generates:

- A clean CSV report
- A console summary for quick review

## Why this project is useful

This is a good fit for entry-level cybersecurity and IAM internships because it shows:

- Access review thinking
- Least privilege awareness
- Data cleanup and role analysis
- Python scripting for security operations
- Reporting and documentation skills

## Project structure

- `iam_access_review.py` - main script
- `sample_users.csv` - sample IAM export
- `flagged_accounts_report.csv` - generated output after running the script
- `requirements.txt` - dependencies

## How to run

```bash
python3 iam_access_review.py --input sample_users.csv --output flagged_accounts_report.csv
```

## Example use case

A security or IT team exports user-role data from Active Directory, Okta, Azure AD, or another IAM platform. This script helps review the data and quickly identify accounts that may require remediation.

## Resume line

Built a Python-based IAM access review tool that analyzed user-role data to identify over-privileged accounts, inactive users, MFA gaps, and terminated accounts with active access, generating actionable reports for remediation.
