#!/usr/bin/env python3
"""IAM Access Review Mini Project.

Reads a CSV of user account records and flags common IAM issues such as
inactive accounts, over-privileged users, MFA gaps, and terminated users with
active access.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from pathlib import Path
from typing import List


PRIVILEGED_ROLES = {
    "global_admin",
    "domain_admin",
    "security_admin",
    "privileged_role_admin",
    "helpdesk_admin",
    "server_admin",
    "db_admin",
}

SHARED_USERNAME_HINTS = {"shared", "test", "generic", "temp", "admin"}
INACTIVE_DAYS_THRESHOLD = 90
DORMANT_ADMIN_DAYS_THRESHOLD = 30


@dataclass
class UserRecord:
    user_id: str
    username: str
    department: str
    role: str
    is_admin: bool
    mfa_enabled: bool
    account_status: str
    employment_status: str
    last_login_days_ago: int


@dataclass
class Finding:
    user_id: str
    username: str
    department: str
    role: str
    severity: str
    finding: str
    recommendation: str


def parse_bool(value: str) -> bool:
    return value.strip().lower() in {"true", "yes", "1", "y"}


def load_users(csv_path: Path) -> List[UserRecord]:
    users: List[UserRecord] = []
    with csv_path.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            users.append(
                UserRecord(
                    user_id=row["user_id"].strip(),
                    username=row["username"].strip(),
                    department=row["department"].strip(),
                    role=row["role"].strip(),
                    is_admin=parse_bool(row["is_admin"]),
                    mfa_enabled=parse_bool(row["mfa_enabled"]),
                    account_status=row["account_status"].strip().lower(),
                    employment_status=row["employment_status"].strip().lower(),
                    last_login_days_ago=int(row["last_login_days_ago"]),
                )
            )
    return users


def evaluate_user(user: UserRecord) -> List[Finding]:
    findings: List[Finding] = []
    role_lower = user.role.lower()
    username_lower = user.username.lower()

    if user.employment_status == "terminated" and user.account_status == "active":
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="Critical",
                finding="Terminated user still has an active account",
                recommendation="Disable the account immediately and validate all active sessions.",
            )
        )

    if user.last_login_days_ago >= INACTIVE_DAYS_THRESHOLD and user.account_status == "active":
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="High",
                finding=f"Inactive account with active access ({user.last_login_days_ago} days since last login)",
                recommendation="Review account ownership and disable or deprovision if no longer needed.",
            )
        )

    if (user.is_admin or role_lower in PRIVILEGED_ROLES) and user.last_login_days_ago >= DORMANT_ADMIN_DAYS_THRESHOLD:
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="High",
                finding=f"Dormant privileged account ({user.last_login_days_ago} days since last login)",
                recommendation="Review privileged access necessity and rotate credentials or remove elevated rights.",
            )
        )

    if (user.is_admin or role_lower in PRIVILEGED_ROLES) and not user.mfa_enabled:
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="Critical",
                finding="Privileged account does not have MFA enabled",
                recommendation="Require MFA immediately for all privileged access.",
            )
        )

    if not user.mfa_enabled and user.account_status == "active":
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="Medium",
                finding="Active account without MFA",
                recommendation="Enroll the user in MFA to reduce account compromise risk.",
            )
        )

    if any(hint in username_lower for hint in SHARED_USERNAME_HINTS):
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="Medium",
                finding="Potential shared or non-personal account naming pattern",
                recommendation="Confirm business justification and enforce named-account access where possible.",
            )
        )

    if role_lower in PRIVILEGED_ROLES and user.department.lower() not in {"it", "security", "infrastructure"}:
        findings.append(
            Finding(
                user_id=user.user_id,
                username=user.username,
                department=user.department,
                role=user.role,
                severity="High",
                finding="Potential over-privileged account outside core admin function",
                recommendation="Validate least-privilege access and remove elevated role if not justified.",
            )
        )

    return findings


def write_findings(findings: List[Finding], output_path: Path) -> None:
    fieldnames = [
        "user_id",
        "username",
        "department",
        "role",
        "severity",
        "finding",
        "recommendation",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(
                {
                    "user_id": finding.user_id,
                    "username": finding.username,
                    "department": finding.department,
                    "role": finding.role,
                    "severity": finding.severity,
                    "finding": finding.finding,
                    "recommendation": finding.recommendation,
                }
            )


def summarize(findings: List[Finding]) -> None:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    print("IAM Access Review Summary")
    print("-" * 28)
    print(f"Total findings: {len(findings)}")
    for severity in ["Critical", "High", "Medium", "Low"]:
        print(f"{severity}: {counts.get(severity, 0)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Flag IAM risks from exported user access data.")
    parser.add_argument("--input", required=True, help="Path to the input CSV file.")
    parser.add_argument("--output", required=True, help="Path to the output CSV report.")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    users = load_users(input_path)
    findings: List[Finding] = []
    for user in users:
        findings.extend(evaluate_user(user))

    write_findings(findings, output_path)
    summarize(findings)
    print(f"\nReport written to: {output_path}")


if __name__ == "__main__":
    main()
