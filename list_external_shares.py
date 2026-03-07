#!/usr/bin/env python3
"""
Google Workspace Drive Audit: List Externally Shared Files & Folders

Lists all files and directories shared outside your domain across all users.
Smart mode: if a folder is shared externally, it reports the folder and skips
individual files within it (unless they have additional external shares).

Prerequisites:
  1. A Google Cloud project with these APIs enabled:
     - Admin SDK Directory API
     - Google Drive API
  2. A service account with domain-wide delegation
  3. The service account's client ID authorized in Admin Console:
     Security → API Controls → Domain-wide Delegation
     with scopes:
       https://www.googleapis.com/auth/admin.directory.user.readonly
       https://www.googleapis.com/auth/drive.readonly
       https://www.googleapis.com/auth/admin.reports.usage.readonly
  4. uv sync (or pip install google-auth google-api-python-client)

Usage:
  # Configure once via .env (or pass CLI flags):
  cp .env.example .env   # edit with your values
  uv run list_external_shares.py

  # Or pass everything on the command line:
  uv run list_external_shares.py --domain yourdomain.com \\
      --admin admin@yourdomain.com \\
      --credentials /path/to/service_account.json \\
      --output external_shares
"""

from __future__ import annotations

import argparse
import csv
import html as html_mod
import json
import os
import random
import stat
import sys
import time
import webbrowser
from datetime import datetime

try:
    from dotenv import load_dotenv
    from google.oauth2 import service_account
    from googleapiclient.discovery import build
    from googleapiclient.errors import HttpError
except ImportError:
    print("\nMissing required Python packages. Install them with:")
    print("  uv sync")
    print("  # or: pip install google-auth google-api-python-client python-dotenv")
    sys.exit(1)

RICH_AVAILABLE = False
try:
    from rich.console import Console
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )

    RICH_AVAILABLE = True
except ImportError:
    pass

# Scopes required for domain-wide delegation (admin mode)
SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/admin.reports.usage.readonly",
]

# Scopes for personal mode (user's own Drive only)
PERSONAL_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/userinfo.email",
]

PERSONAL_TOKEN_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".gdrive_personal_token.json"
)

# Default approved-list file (in the same directory as this script).
# If this file exists it is loaded automatically; use --approved to override.
DEFAULT_APPROVED_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "approved.txt"
)

SETUP_GUIDE = """
╔══════════════════════════════════════════════════════════════════════╗
║              SERVICE ACCOUNT SETUP GUIDE                             ║
╚══════════════════════════════════════════════════════════════════════╝

Your credentials file is missing or invalid. Follow these steps to create one:

━━━ STEP 1: Create a Google Cloud Project ━━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Go to https://console.cloud.google.com/
  2. Click the project dropdown at the top → "New Project"
  3. Name it something like "Drive Audit" and click Create
  4. Make sure the new project is selected

━━━ STEP 2: Enable the Required APIs ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Go to https://console.cloud.google.com/apis/library
  2. Search for and enable BOTH of these:
     • "Admin SDK API"
     • "Google Drive API"

━━━ STEP 3: Create a Service Account ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Go to https://console.cloud.google.com/iam-admin/serviceaccounts
  2. Click "+ Create Service Account"
  3. Name: "drive-audit" (or whatever you like)
  4. Click "Create and Continue"
  5. Skip the optional role/access steps, click "Done"
  6. Click on the new service account email in the list
  7. Go to the "Keys" tab
  8. Click "Add Key" → "Create new key" → choose JSON → "Create"
  9. A .json file will download — this is your credentials file!
     Save it somewhere safe (e.g. ~/.config/drive-audit-sa.json)

━━━ STEP 4: Enable Domain-Wide Delegation ━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. On the same service account page, go to "Details" tab
  2. Expand "Advanced settings"
  3. Copy the "Client ID" (a long number like 1234567890)
  4. Go to your Google Admin Console: https://admin.google.com/
  5. Navigate to: Security → Access and data control → API controls
  6. Click "Manage Domain Wide Delegation"
  7. Click "Add new"
  8. Paste the Client ID
  9. For OAuth Scopes, paste this EXACT comma-separated list:

     https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly

  10. Click "Authorize"

━━━ STEP 5: Run this script ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  uv run list_external_shares.py \\
    --domain yourdomain.com \\
    --admin admin@yourdomain.com \\
    --credentials /path/to/your-downloaded-sa-key.json

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

DELEGATION_GUIDE = """
╔══════════════════════════════════════════════════════════════════════╗
║          DOMAIN-WIDE DELEGATION NOT CONFIGURED                       ║
╚══════════════════════════════════════════════════════════════════════╝

The service account exists but does not have permission to impersonate
users in your domain. You need to authorize it in the Admin Console.

━━━ Fix: Authorize Domain-Wide Delegation ━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Open your credentials JSON file and find the "client_id" field
     (or look in the Google Cloud Console under the service account details)

  2. Go to: https://admin.google.com/
     → Security → Access and data control → API controls
     → Manage Domain Wide Delegation

  3. Click "Add new" and enter:

     Client ID:    {client_id}
     OAuth Scopes: https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly

  4. Click "Authorize"

  5. Wait 1-2 minutes for changes to propagate, then re-run this script.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

API_NOT_ENABLED_GUIDE = """
╔══════════════════════════════════════════════════════════════════════╗
║              REQUIRED API NOT ENABLED                                ║
╚══════════════════════════════════════════════════════════════════════╝

The API "{api_name}" is not enabled in your Google Cloud project.

━━━ Fix: Enable the API ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Go to: https://console.cloud.google.com/apis/library
  2. Make sure the correct project is selected at the top
  3. Search for: "{api_search}"
  4. Click on it and press "Enable"
  5. Wait a minute, then re-run this script.

  Required APIs for this script:
    • Admin SDK API       → lists users in your domain
    • Google Drive API    → reads file permissions

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

INSUFFICIENT_ADMIN_GUIDE = """
╔══════════════════════════════════════════════════════════════════════╗
║              INSUFFICIENT ADMIN PRIVILEGES                           ║
╚══════════════════════════════════════════════════════════════════════╝

The admin account "{admin_email}" does not have sufficient privileges
to list users in the domain.

━━━ Fix ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  The --admin email must be a Super Admin account in your Google
  Workspace domain.

  To check:
    1. Go to https://admin.google.com/
    2. Navigate to: Account → Admin roles
    3. Confirm the account has the "Super Admin" role

  If you don't have super admin access, ask your domain admin to
  either run this script or grant you the necessary role.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""


def interactive_setup() -> None:
    """Walk the user through credential setup, opening browser pages as needed."""
    print("=" * 60)
    print("  Interactive Setup — Google Workspace Drive Audit")
    print("=" * 60)

    # ── Step 1: Domain & admin ──
    print("\n━━━ Step 1 of 5: Basic configuration ━━━━━━━━━━━━━━━━━━━━━━━━\n")
    domain = input("  Your Google Workspace domain (e.g. example.com): ").strip()
    if not domain:
        print("  Domain is required. Aborting.")
        sys.exit(1)
    admin = input(f"  Super admin email (e.g. admin@{domain}): ").strip()
    if not admin:
        print("  Admin email is required. Aborting.")
        sys.exit(1)

    # ── Step 2: Google Cloud project ──
    print("\n━━━ Step 2 of 5: Create a Google Cloud project ━━━━━━━━━━━━━\n")
    print("  I'll open the Google Cloud Console. Create a new project")
    print("  (or select an existing one) for this audit.\n")
    input("  Press Enter to open Google Cloud Console...")
    webbrowser.open("https://console.cloud.google.com/projectcreate")
    input("  Press Enter when your project is ready...")

    # ── Step 3: Enable APIs ──
    print("\n━━━ Step 3 of 5: Enable required APIs ━━━━━━━━━━━━━━━━━━━━━━\n")
    print("  I'll open the API Library. Before enabling, make sure your")
    print("  project is selected in the dropdown at the top of the page.\n")
    print("  Enable BOTH of these APIs:")
    print("    1. Admin SDK API")
    print("    2. Google Drive API\n")
    input("  Press Enter to open the API Library...")
    webbrowser.open("https://console.cloud.google.com/apis/library")
    print("\n  Check the project selector at the top — select your project.")
    print("  Then search for and enable 'Admin SDK API'.")
    input("  Press Enter when Admin SDK API is enabled...")
    print("  Now search for and enable 'Google Drive API'.")
    input("  Press Enter when Google Drive API is enabled...")

    # ── Step 4: Service account ──
    print("\n━━━ Step 4 of 5: Create a service account & download key ━━━\n")
    print("  I'll open the Service Accounts page.")
    print("  Make sure your project is selected at the top, then:\n")
    print("    1. Click '+ Create Service Account'")
    print("    2. Name it (e.g. 'drive-audit'), click Create")
    print("    3. Skip the optional role steps, click Done")
    print("    4. Click the new service account in the list")
    print("    5. Go to the 'Keys' tab")
    print("    6. Click 'Add Key' → 'Create new key' → JSON → Create")
    print("    7. Save the downloaded .json file somewhere safe\n")
    input("  Press Enter to open Service Accounts...")
    webbrowser.open("https://console.cloud.google.com/iam-admin/serviceaccounts")
    print()
    creds_path = input("  Path to the downloaded JSON key file: ").strip()
    if not creds_path:
        print("  Credentials path is required. Aborting.")
        sys.exit(1)
    creds_path = os.path.expanduser(creds_path)

    # Validate the credentials file
    if not os.path.exists(creds_path):
        print(f"\n  File not found: {creds_path}")
        print("  Make sure you entered the correct path. Aborting.")
        sys.exit(1)

    try:
        with open(creds_path, "r") as f:
            sa_data = json.load(f)
        client_id = sa_data.get("client_id", "")
    except (json.JSONDecodeError, PermissionError) as exc:
        print(f"\n  Could not read credentials file: {exc}")
        sys.exit(1)

    if not client_id:
        print("\n  WARNING: Could not find client_id in the JSON file.")
        client_id = input("  Enter the service account Client ID manually: ").strip()

    # ── Step 5: Domain-wide delegation ──
    print("\n━━━ Step 5 of 5: Authorize domain-wide delegation ━━━━━━━━━━\n")
    print("  I'll open the Admin Console delegation page. You need to:")
    print("    1. Click 'Add new'")
    print(f"    2. Client ID: {client_id}")
    print("    3. OAuth Scopes (paste this exactly):")
    print("       https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly")
    print("    4. Click 'Authorize'\n")
    input("  Press Enter to open the Admin Console...")
    webbrowser.open("https://admin.google.com/ac/owl/domainwidedelegation")
    input("  Press Enter when delegation is authorized...")

    # ── Write .env ──
    print("\n━━━ Saving configuration ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n")
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    env_content = (
        f"GDRIVE_DOMAIN={domain}\n"
        f"GDRIVE_ADMIN={admin}\n"
        f"GDRIVE_CREDENTIALS={creds_path}\n"
    )
    if os.path.exists(env_path):
        print(f"  .env already exists at {env_path}")
        resp = input("  Overwrite? [y/N] ").strip()
        if resp.lower() != "y":
            print("\n  Skipped writing .env. You can set it manually:")
            print(f"  {env_content}")
            print("Setup complete! Run:  uv run list_external_shares.py")
            return
    with open(env_path, "w") as f:
        f.write(env_content)
    print(f"  ✓ Saved to {env_path}")

    print(f"\n{'=' * 60}")
    print("  ✓ Setup complete!")
    print(f"{'=' * 60}")
    print("\n  Run the audit with:\n")
    print("    uv run list_external_shares.py\n")
    print("  Or for a single user test:\n")
    print(f"    uv run list_external_shares.py --user {admin}\n")


def interactive_personal_setup() -> str:
    """Walk the user through creating an OAuth client ID for personal mode.

    Returns the path to the downloaded client secrets JSON file.
    """
    print("=" * 60)
    print("  Personal Mode Setup — Scan Your Own Drive")
    print("=" * 60)

    # ── Step 1: Google Cloud project ──
    print("\n━━━ Step 1 of 4: Create a Google Cloud project ━━━━━━━━━━━━━\n")
    print("  I'll open the Google Cloud Console. Create a new project")
    print("  (or select an existing one).\n")
    input("  Press Enter to open Google Cloud Console...")
    webbrowser.open("https://console.cloud.google.com/projectcreate")
    input("  Press Enter when your project is ready...")

    # ── Step 2: Enable Drive API ──
    print("\n━━━ Step 2 of 4: Enable the Google Drive API ━━━━━━━━━━━━━━\n")
    print("  I'll open the API Library. Make sure your project is")
    print("  selected in the dropdown at the top of the page.\n")
    print("  Search for 'Google Drive API' and click Enable.\n")
    input("  Press Enter to open the API Library...")
    webbrowser.open("https://console.cloud.google.com/apis/library/drive.googleapis.com")
    input("  Press Enter when Google Drive API is enabled...")

    # ── Step 3: OAuth consent screen ──
    print("\n━━━ Step 3 of 4: Configure OAuth consent screen ━━━━━━━━━━━\n")
    print("  I'll open the OAuth consent screen settings.\n")
    print("  Configure it as follows:")
    print("    • User type: Internal (Workspace) or External (personal Gmail)")
    print("    • App name: anything (e.g. 'Drive Audit')")
    print("    • User support email: your email")
    print("    • Scopes: click 'Add or remove scopes', find")
    print("      'Google Drive API .../auth/drive.readonly' and tick it")
    print("    • If External: add your email as a test user\n")
    input("  Press Enter to open OAuth consent screen...")
    webbrowser.open("https://console.cloud.google.com/apis/credentials/consent")
    input("  Press Enter when the consent screen is configured...")

    # ── Step 4: Create OAuth client ID ──
    print("\n━━━ Step 4 of 4: Create OAuth client ID & download JSON ━━━\n")
    print("  I'll open the Credentials page.\n")
    print("    1. Click '+ Create Credentials' → 'OAuth client ID'")
    print("    2. Application type: Desktop app")
    print("    3. Name: anything (e.g. 'Drive Audit Desktop')")
    print("    4. Click 'Create'")
    print("    5. Click 'Download JSON' on the confirmation dialog")
    print("    6. Save the file somewhere safe\n")
    input("  Press Enter to open the Credentials page...")
    webbrowser.open("https://console.cloud.google.com/apis/credentials")
    print()
    creds_path = input("  Path to the downloaded client secret JSON file: ").strip()
    if not creds_path:
        print("  Path is required. Aborting.")
        sys.exit(1)
    creds_path = os.path.expanduser(creds_path)

    if not os.path.exists(creds_path):
        print(f"\n  File not found: {creds_path}")
        print("  Make sure you entered the correct path. Aborting.")
        sys.exit(1)

    # Quick validation — should contain "installed" key
    try:
        with open(creds_path, "r") as f:
            data = json.load(f)
        if "installed" not in data:
            print("\n  ⚠ This doesn't look like a Desktop OAuth client JSON.")
            print("  Expected a file with an 'installed' key.")
            print("  Make sure you chose 'Desktop app' as the application type.")
            resp = input("  Continue anyway? [y/N] ").strip()
            if resp.lower() != "y":
                sys.exit(1)
    except (json.JSONDecodeError, PermissionError) as exc:
        print(f"\n  Could not read file: {exc}")
        sys.exit(1)

    print(f"\n{'=' * 60}")
    print("  ✓ Personal mode setup complete!")
    print(f"{'=' * 60}")
    print("\n  Run the audit with:\n")
    print(f"    uv run list_external_shares.py --personal {creds_path}\n")

    return creds_path


def _log(message: str) -> None:
    """Print a message, using rich console if available to avoid clobbering progress bars."""
    if RICH_AVAILABLE:
        Console(stderr=True).print(message)
    else:
        print(message)


def execute_with_retry(request, max_retries: int = 5) -> dict:
    """Execute a Google API request with exponential backoff on retryable errors."""
    for attempt in range(max_retries):
        try:
            return request.execute()
        except HttpError as e:
            if e.resp and e.resp.status in (429, 500, 503) and attempt < max_retries - 1:
                wait = (2 ** attempt) + random.uniform(0, 1)
                _log(f"    Rate limited ({e.resp.status}), retrying in {wait:.1f}s...")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("Unreachable")


def sanitize_csv_value(value: str) -> str:
    """Prevent CSV injection by prefixing dangerous leading characters."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def load_approved_file(filepath: str) -> tuple[list[str], set[str]]:
    """Parse an approved-list file into domain and email lists.

    Returns ``(approved_domains, approved_emails)`` where:
    - ``approved_domains`` contains bare domain strings (e.g. ``"example.com"``)
    - ``approved_emails`` contains full email addresses

    Lines starting with ``#`` are comments, blank lines are skipped.
    A line like ``@example.com`` adds to *approved_domains*.
    Any other non-blank line is treated as an exact email address.
    Wildcard patterns (``*.example.com``, ``*@example.com``) add the
    domain portion to *approved_domains*.
    """
    approved_domains: list[str] = []
    approved_emails: set[str] = set()
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            entry = line.strip().lower()
            if not entry or entry.startswith("#"):
                continue
            if entry.startswith("@"):
                approved_domains.append(entry[1:])  # @domain.com → domain.com
            else:
                approved_emails.add(entry)
                if entry.startswith("*.") or entry.startswith("*@"):
                    approved_domains.append(entry.lstrip("*@."))
    return approved_domains, approved_emails


def validate_credentials_file(credentials_file: str) -> dict:
    """Validate the service account JSON file exists and has the right structure."""

    if not os.path.exists(credentials_file):
        print(f"\n❌ Credentials file not found: {credentials_file}")
        print(SETUP_GUIDE)
        sys.exit(1)

    # Warn if file permissions are too open
    try:
        file_mode = os.stat(credentials_file).st_mode
        if file_mode & (stat.S_IRGRP | stat.S_IROTH):
            perms = oct(file_mode)[-3:]
            print(f"  WARNING: Credentials file is readable by others (mode: {perms})")
            print(f"  Consider restricting: chmod 600 {credentials_file}")
    except OSError:
        pass

    try:
        with open(credentials_file, "r") as f:
            data = json.load(f)
    except json.JSONDecodeError:
        print(f"\n❌ Credentials file is not valid JSON: {credentials_file}")
        print("   Make sure you downloaded the correct JSON key file from")
        print("   Google Cloud Console → Service Accounts → Keys tab.")
        print(SETUP_GUIDE)
        sys.exit(1)
    except PermissionError:
        print(f"\n❌ Cannot read credentials file (permission denied): {credentials_file}")
        print(f"   Try: chmod 600 {credentials_file}")
        sys.exit(1)

    # Check it's a service account key (not OAuth client or something else)
    required_fields = ["type", "project_id", "private_key", "client_email"]
    missing = [f for f in required_fields if f not in data]

    if missing:
        print(f"\n❌ Credentials file is missing required fields: {', '.join(missing)}")
        if data.get("type") == "authorized_user":
            print("\n   This looks like an OAuth user credential, not a service account.")
            print("   You need a SERVICE ACCOUNT key file instead.")
        elif "installed" in data or "web" in data:
            print("\n   This looks like an OAuth client ID file, not a service account key.")
            print("   You need to create a service account and download its JSON key.")
        print(SETUP_GUIDE)
        sys.exit(1)

    if data.get("type") != "service_account":
        print(f"\n❌ Credentials file type is '{data.get('type')}', expected 'service_account'.")
        print(SETUP_GUIDE)
        sys.exit(1)

    if not data.get("private_key", "").startswith("-----BEGIN"):
        print("\n❌ Credentials file has an invalid or empty private key.")
        print("   Try creating a new key in Google Cloud Console:")
        print("   IAM → Service Accounts → [your SA] → Keys → Add Key → Create new key → JSON")
        sys.exit(1)

    client_id = data.get("client_id", "unknown")
    client_email = data.get("client_email", "unknown")
    project_id = data.get("project_id", "unknown")

    print(f"✓ Credentials file valid")
    print(f"  Project:         {project_id}")
    print(f"  Service account: {client_email}")
    print(f"  Client ID:       {client_id}")

    return data


def get_personal_credentials(client_secrets_file: str):
    """Authenticate as the current user via OAuth browser flow.

    On first run, opens a browser for consent and saves the token locally.
    On subsequent runs, reuses the saved token (refreshing if needed).
    Returns (credentials, user_email).
    """
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow

    creds = None

    # Try to load saved token
    if os.path.exists(PERSONAL_TOKEN_FILE):
        creds = Credentials.from_authorized_user_file(PERSONAL_TOKEN_FILE, PERSONAL_SCOPES)

    # Refresh or re-authenticate
    if creds and creds.expired and creds.refresh_token:
        try:
            creds.refresh(Request())
        except Exception:
            creds = None  # Token invalid, re-authenticate

    if not creds or not creds.valid:
        flow = InstalledAppFlow.from_client_secrets_file(client_secrets_file, PERSONAL_SCOPES)
        creds = flow.run_local_server(port=0)
        # Save token for next run
        with open(PERSONAL_TOKEN_FILE, "w") as token_f:
            token_f.write(creds.to_json())
        print(f"  Token saved to {PERSONAL_TOKEN_FILE}")

    # Discover the authenticated user's email
    oauth2_service = build("oauth2", "v2", credentials=creds)
    user_info = oauth2_service.userinfo().get().execute()
    user_email = user_info.get("email", "unknown")

    return creds, user_email


def get_delegated_credentials(credentials_file: str, scopes: list[str], subject: str):
    """Create credentials delegated to a specific user."""
    credentials = service_account.Credentials.from_service_account_file(
        credentials_file, scopes=scopes
    )
    return credentials.with_subject(subject)


def list_all_users(
    credentials_file: str, admin_email: str, domain: str, sa_data: dict
) -> list[str]:
    """List all active users in the domain using the Admin SDK."""
    try:
        creds = get_delegated_credentials(credentials_file, SCOPES, admin_email)
        service = build("admin", "directory_v1", credentials=creds)
    except Exception as e:
        print(f"\n❌ Failed to create Admin SDK client: {e}")
        print(DELEGATION_GUIDE.format(client_id=sa_data.get("client_id", "???")))
        sys.exit(1)

    users = []
    page_token = None

    print(f"\nFetching users for domain: {domain}")
    try:
        while True:
            results = execute_with_retry(
                service.users().list(
                    domain=domain,
                    maxResults=500,
                    pageToken=page_token,
                    orderBy="email",
                    fields="nextPageToken,users(primaryEmail,suspended)",
                )
            )
            for user in results.get("users", []):
                if not user.get("suspended", False):
                    users.append(user["primaryEmail"])

            page_token = results.get("nextPageToken")
            if not page_token:
                break

    except HttpError as e:
        error_reason = ""
        try:
            if e.content:
                error_detail = json.loads(e.content.decode("utf-8"))
                error_reason = error_detail.get("error", {}).get("message", "")
        except Exception:
            pass
        if not error_reason:
            error_reason = str(e)

        status = e.resp.status if e.resp else 0

        if status == 403:
            if "not authorized" in error_reason.lower() or "delegation" in error_reason.lower():
                print(f"\n❌ Domain-wide delegation error: {error_reason}")
                print(DELEGATION_GUIDE.format(client_id=sa_data.get("client_id", "???")))
            elif "not enabled" in error_reason.lower() or "has not been used" in error_reason.lower():
                print(f"\n❌ API not enabled: {error_reason}")
                print(API_NOT_ENABLED_GUIDE.format(
                    api_name="Admin SDK API",
                    api_search="Admin SDK API",
                ))
            else:
                print(f"\n❌ Access denied listing users: {error_reason}")
                print(INSUFFICIENT_ADMIN_GUIDE.format(admin_email=admin_email))
            sys.exit(1)

        elif status == 401:
            print(f"\n❌ Authentication failed: {error_reason}")
            print(DELEGATION_GUIDE.format(client_id=sa_data.get("client_id", "???")))
            sys.exit(1)

        elif status == 404:
            print(f"\n❌ Domain not found: {domain}")
            print(f"   Double-check the --domain value matches your Workspace domain exactly.")
            sys.exit(1)

        else:
            print(f"\n❌ Unexpected error ({status}): {error_reason}")
            print(f"   Full error: {e}")
            sys.exit(1)

    except Exception as e:
        error_msg = str(e).lower()
        if "unauthorized_client" in error_msg or "delegation" in error_msg:
            print(f"\n❌ Domain-wide delegation is not set up: {e}")
            print(DELEGATION_GUIDE.format(client_id=sa_data.get("client_id", "???")))
            sys.exit(1)
        elif "invalid_grant" in error_msg:
            print(f"\n❌ Invalid grant — the admin email may be wrong: {e}")
            print(f"   Make sure --admin ({admin_email}) is a real Super Admin in your domain.")
            sys.exit(1)
        else:
            print(f"\n❌ Failed to list users: {e}")
            sys.exit(1)

    print(f"✓ Found {len(users)} active users")
    return users


def is_external_permission(
    perm: dict,
    domain: str,
    approved_domains: list[str] | None = None,
    approved_emails: set[str] | None = None,
) -> bool:
    """Check if a permission grants access outside the domain.

    Permissions from addresses matching *approved_domains* or
    *approved_emails* (e.g. Google service accounts) are silently
    treated as internal.
    """
    perm_type = perm.get("type", "")

    if perm_type == "anyone":
        return True

    if perm_type == "domain":
        perm_domain = perm.get("domain", "")
        if perm_domain.lower() != domain.lower():
            return True

    if perm_type in ("user", "group"):
        email = perm.get("emailAddress", "")
        if email and not email.lower().endswith("@" + domain.lower()):
            email_lower = email.lower()
            # Check exact email match
            if approved_emails and email_lower in approved_emails:
                return False
            # Check domain match
            if approved_domains:
                email_domain = email_lower.rsplit("@", 1)[-1]
                if email_domain in approved_domains:
                    return False
            return True

    return False


def get_external_permissions(
    perm_list: list[dict],
    domain: str,
    approved_domains: list[str] | None = None,
    approved_emails: set[str] | None = None,
) -> list[dict]:
    """Return list of external permission details."""
    external = []
    for perm in perm_list:
        if is_external_permission(perm, domain, approved_domains, approved_emails):
            detail = {
                "type": perm.get("type", ""),
                "role": perm.get("role", ""),
                "email": perm.get("emailAddress", ""),
                "domain": perm.get("domain", ""),
                "anyone": perm.get("type") == "anyone",
            }
            external.append(detail)
    return external


def _is_under_external_folder(
    file_parents: list[str],
    externally_shared_folder_ids: set[str],
    folder_parents: dict[str, list[str]],
) -> bool:
    """Walk up the folder tree to check if any ancestor is externally shared."""
    visited: set[str] = set()
    queue = list(file_parents)
    while queue:
        pid = queue.pop()
        if pid in visited:
            continue
        visited.add(pid)
        if pid in externally_shared_folder_ids:
            return True
        # Walk up to this folder's parents
        queue.extend(folder_parents.get(pid, []))
    return False


def get_user_file_count(credentials_file: str, admin_email: str, user_email: str) -> int | None:
    """Fetch approximate Drive file count for a user via the Admin Reports API.

    Returns the number of owned items, or None if unavailable.
    The data is 24-48 hours old but good enough for progress estimation.
    """
    creds = get_delegated_credentials(credentials_file, SCOPES, admin_email)
    service = build("admin", "reports_v1", credentials=creds)

    # Reports API requires a date at least 2 days in the past
    from datetime import date, timedelta

    report_date = (date.today() - timedelta(days=2)).isoformat()

    try:
        response = execute_with_retry(
            service.userUsageReport().get(
                userKey=user_email,
                date=report_date,
                parameters="drive:num_owned_items_total",
            )
        )
        for report in response.get("usageReports", []):
            for param in report.get("parameters", []):
                if param.get("name") == "drive:num_owned_items_total":
                    val = param.get("intValue")
                    if val is not None:
                        return int(val)
    except Exception:
        pass  # Fall back to indeterminate progress
    return None


def audit_user_drive(
    credentials_file: str,
    user_email: str,
    domain: str,
    progress_callback: object | None = None,
    credentials: object | None = None,
    owned_only: bool = False,
    approved_domains: list[str] | None = None,
    approved_emails: set[str] | None = None,
) -> list[dict] | None:
    """Audit a single user's Drive for external shares.

    Returns a list of dicts with file/folder info and external permissions,
    or None if the scan failed.

    Uses smart filtering: if a folder is shared externally, files inside it
    are skipped unless they have *additional* external shares beyond what
    the folder provides.

    If `credentials` is provided, it is used directly (personal mode).
    Otherwise, delegated credentials are built from the service account.
    """
    if credentials is not None:
        creds = credentials
    else:
        creds = get_delegated_credentials(credentials_file, SCOPES, user_email)
    service = build("drive", "v3", credentials=creds)

    results = []
    externally_shared_folder_ids: set[str] = set()
    # Map folder_id -> list of parent IDs (for ancestry traversal)
    folder_parents: dict[str, list[str]] = {}
    page_token = None

    try:
        all_items: list[tuple[dict, list[dict]]] = []
        total_files = 0
        while True:
            response = execute_with_retry(
                service.files().list(
                    q="trashed = false",
                    corpora="user",
                    fields="nextPageToken,files(id,name,mimeType,owners,parents,"
                    "permissions(id,type,role,emailAddress,domain),webViewLink)",
                    pageSize=1000,
                    includeItemsFromAllDrives=False,
                    supportsAllDrives=False,
                    pageToken=page_token,
                )
            )

            files = response.get("files", [])
            total_files += len(files)
            if progress_callback is not None:
                progress_callback(total_files)  # type: ignore[operator]
            else:
                print(f"  Scanning... {total_files:,} files", end="\r", flush=True)

            for f in files:
                # Track all folder parent relationships for ancestry walking
                if f.get("mimeType") == "application/vnd.google-apps.folder":
                    folder_parents[f["id"]] = f.get("parents", [])

                permissions = f.get("permissions", [])
                ext_perms = get_external_permissions(
                    permissions, domain, approved_domains, approved_emails
                )
                if ext_perms:
                    all_items.append((f, ext_perms))
                    if f.get("mimeType") == "application/vnd.google-apps.folder":
                        externally_shared_folder_ids.add(f["id"])

            page_token = response.get("nextPageToken")
            if not page_token:
                break

        # Clear the progress line
        print("                                        ", end="\r", flush=True)

        # Second pass: filter out files whose ancestor folder is already reported
        for f, ext_perms in all_items:
            is_folder = f.get("mimeType") == "application/vnd.google-apps.folder"
            parents = f.get("parents", [])

            # Skip files (not folders) if any ancestor is externally shared
            if not is_folder and parents:
                if _is_under_external_folder(
                    parents, externally_shared_folder_ids, folder_parents
                ):
                    continue

            owners = f.get("owners", [])
            owner_email = owners[0].get("emailAddress", "") if owners else ""

            perm_descriptions = []
            for p in ext_perms:
                if p["anyone"]:
                    perm_descriptions.append(f"anyone with the link ({p['role']})")
                elif p["domain"]:
                    perm_descriptions.append(
                        f"domain:{p['domain']} ({p['role']})"
                    )
                elif p["email"]:
                    perm_descriptions.append(f"{p['email']} ({p['role']})")

            results.append(
                {
                    "user": user_email,
                    "owner": owner_email,
                    "file_id": f["id"],
                    "parent_id": parents[0] if parents else "",
                    "name": f.get("name", ""),
                    "type": "folder" if is_folder else "file",
                    "mime_type": f.get("mimeType", ""),
                    "link": f.get("webViewLink", ""),
                    "external_shares": "; ".join(perm_descriptions),
                }
            )

    except HttpError as e:
        error_reason = ""
        try:
            if e.content:
                error_detail = json.loads(e.content.decode("utf-8"))
                error_reason = error_detail.get("error", {}).get("message", "")
        except Exception:
            pass
        if not error_reason:
            error_reason = str(e)

        status = e.resp.status if e.resp else 0

        if status == 403:
            if "not enabled" in error_reason.lower() or "has not been used" in error_reason.lower():
                print(f"\n❌ Google Drive API not enabled!")
                print(API_NOT_ENABLED_GUIDE.format(
                    api_name="Google Drive API",
                    api_search="Google Drive API",
                ))
                sys.exit(1)
            elif "delegation" in error_reason.lower() or "not authorized" in error_reason.lower():
                print(f"  ⚠ Delegation denied for {user_email}: {error_reason}")
                print(f"    Make sure the Drive scope is in your domain-wide delegation config.")
                print(f"    Required scope: https://www.googleapis.com/auth/drive.readonly")
            else:
                print(f"  ⚠ Access denied for {user_email}: {error_reason}")
        elif status == 404:
            print(f"  ⚠ Drive not found for {user_email}")
        else:
            print(f"  ⚠ Error for {user_email} ({status}): {error_reason}")

        return None

    except Exception as e:
        error_msg = str(e).lower()
        if "unauthorized_client" in error_msg or "delegation" in error_msg:
            print(f"  ⚠ Delegation not authorized for Drive scope on {user_email}")
            print(f"    Ensure this scope is authorized: https://www.googleapis.com/auth/drive.readonly")
        else:
            print(f"  ⚠ Unexpected error for {user_email}: {e}")

        return None

    if owned_only:
        results = [r for r in results if r["owner"].lower() == user_email.lower()]

    return results


def write_html_report(
    results: list[dict],
    output_path: str,
    users_scanned: int,
    errors: int,
    domain: str = "",
    allowlist_domains: int = 0,
    allowlist_emails: int = 0,
) -> None:
    """Write a self-contained HTML report with clickable Google Drive links."""
    e = html_mod.escape
    folders = sum(1 for r in results if r["type"] == "folder")
    files = sum(1 for r in results if r["type"] == "file")
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    domain_lower = domain.lower()

    internal_count = sum(
        1 for r in results
        if r.get("owner", "").lower().endswith("@" + domain_lower)
    )
    external_owner_count = len(results) - internal_count

    # ── Build tree: group child folders under their externally-shared parent ──
    result_by_id: dict[str, dict] = {r["file_id"]: r for r in results}
    children_of: dict[str, list[dict]] = {}
    for r in results:
        pid = r.get("parent_id", "")
        if pid and pid in result_by_id:
            children_of.setdefault(pid, []).append(r)

    # Count all descendants (recursive) for each item
    def _count_descendants(file_id: str) -> int:
        kids = children_of.get(file_id, [])
        return sum(1 + _count_descendants(k["file_id"]) for k in kids)

    # Root items: those whose parent is not in the result set
    roots = [r for r in results if r.get("parent_id", "") not in result_by_id]

    # Sort roots: internal owners first, then by owner name
    def _owner_sort_key(r: dict) -> tuple[int, str]:
        owner = r.get("owner", "").lower()
        is_internal = 0 if owner.endswith("@" + domain_lower) else 1
        return (is_internal, owner)

    roots.sort(key=_owner_sort_key)

    # ── Render rows recursively ──
    rows_html: list[str] = []

    def _render_row(r: dict, depth: int = 0, parent_file_id: str = "") -> None:
        shares = r.get("external_shares", "")
        share_parts = [s.strip() for s in shares.split(";") if s.strip()]

        # Detect public links and external write/owner access
        has_public_link = any(s.startswith("anyone with the link") for s in share_parts)
        has_ext_write = any(
            "(writer)" in s or "(owner)" in s for s in share_parts
        )

        def _pill_class(s: str) -> str:
            is_public = s.startswith("anyone with the link")
            is_write = "(writer)" in s or "(owner)" in s
            if is_public:
                return " pill-public"
            elif is_write:
                return " pill-danger"
            return ""

        pills = "".join(
            '<span class="pill{cls}">{text}</span>'.format(
                cls=_pill_class(s),
                text=e(s),
            )
            for s in share_parts
        )
        link_html = (
            f'<a href="{e(r["link"])}" target="_blank">{e(r["name"])}</a>'
            if r.get("link")
            else e(r["name"])
        )
        type_class = "folder" if r["type"] == "folder" else "file"
        owner = r.get("owner", "")
        owner_is_internal = owner.lower().endswith("@" + domain_lower) if owner else False
        owner_is_external = not owner_is_internal if owner else False
        owner_class = "owner-ext" if owner_is_external else ""
        owner_badge = (
            ' <span class="ext-badge">external</span>' if owner_is_external else ""
        )

        # Flag: internal owner + (external write OR public link) = actionable risk
        is_warning = owner_is_internal and (has_ext_write or has_public_link)

        css_classes = []
        if owner_is_external:
            css_classes.append("ext-owner")
        if is_warning:
            css_classes.append("warning-row")
        if depth > 0:
            css_classes.append("child-row")
        class_attr_parts = [f'class="{" ".join(css_classes)}"'] if css_classes else []

        # Data attributes for collapsible tree
        file_id = r["file_id"]
        class_attr_parts.append(f'data-file-id="{e(file_id)}"')
        if parent_file_id:
            class_attr_parts.append(f'data-parent="{e(parent_file_id)}"')
        data_attrs = " ".join(class_attr_parts)

        indent = f'<span class="indent" style="padding-left:{depth * 1.5}rem">' if depth else ""
        indent_close = "</span>" if depth else ""
        arrow = '<span class="child-arrow">\u21b3</span> ' if depth > 0 else ""

        desc_count = _count_descendants(file_id)

        # Toggle arrow for parent rows that have children
        toggle = ""
        if desc_count > 0:
            toggle = (
                f'<span class="toggle" data-target="{e(file_id)}" '
                f'onclick="toggleChildren(this)" title="Collapse/expand nested items">'
                f'\u25bc</span> '
            )

        child_badge = (
            f' <span class="child-count">{desc_count} nested</span>'
            if desc_count > 0
            else ""
        )

        rows_html.append(
            f"<tr {data_attrs}>"
            f"<td>{indent}{arrow}{toggle}{link_html}{child_badge}{indent_close}</td>"
            f'<td><span class="type-badge {type_class}">{e(r["type"])}</span></td>'
            f'<td class="{owner_class}">{e(owner)}{owner_badge}</td>'
            f'<td>{e(r.get("user", ""))}</td>'
            f'<td class="shares">{pills}</td>'
            f"</tr>"
        )

        # Render children sorted by name
        kids = children_of.get(file_id, [])
        for child in sorted(kids, key=lambda c: c.get("name", "").lower()):
            _render_row(child, depth + 1, parent_file_id=file_id)

    for root in roots:
        _render_row(root)

    error_card = ""
    if errors:
        error_card = (
            f'<div class="card error">'
            f'<div class="card-value">{errors}</div>'
            f'<div class="card-label">Errors</div>'
            f'</div>'
        )

    allowlist_total = allowlist_domains + allowlist_emails
    allowlist_card = ""
    if allowlist_total:
        parts = []
        if allowlist_domains:
            parts.append(f"{allowlist_domains} domain{'s' if allowlist_domains != 1 else ''}")
        if allowlist_emails:
            parts.append(f"{allowlist_emails} email{'s' if allowlist_emails != 1 else ''}")
        allowlist_card = (
            f'<div class="card">'
            f'<div class="card-value">{allowlist_total}</div>'
            f'<div class="card-label">Approved ({", ".join(parts)})</div>'
            f'</div>'
        )

    html_content = f"""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>External Sharing Report</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #f5f5f5; color: #333; padding: 2rem; }}
  h1 {{ font-size: 1.5rem; margin-bottom: 0.25rem; }}
  .subtitle {{ color: #666; font-size: 0.9rem; margin-bottom: 1.5rem; }}
  .cards {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .card {{ background: #fff; border-radius: 8px; padding: 1rem 1.5rem;
           box-shadow: 0 1px 3px rgba(0,0,0,0.1); min-width: 120px; }}
  .card-value {{ font-size: 1.8rem; font-weight: 700; }}
  .card-label {{ color: #666; font-size: 0.8rem; text-transform: uppercase; }}
  .card.error .card-value {{ color: #d32f2f; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
           border-radius: 8px; overflow: hidden;
           box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th {{ background: #f8f8f8; text-align: left; padding: 0.75rem 1rem;
       font-size: 0.8rem; text-transform: uppercase; color: #666;
       border-bottom: 2px solid #eee; }}
  td {{ padding: 0.6rem 1rem; border-bottom: 1px solid #f0f0f0;
       font-size: 0.9rem; vertical-align: top; }}
  tr:hover {{ background: #fafafa; }}
  tr.child-row {{ background: #f9fbff; }}
  tr.child-row:hover {{ background: #f0f5ff; }}
  a {{ color: #1a73e8; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .type-badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
                 font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }}
  .type-badge.folder {{ background: #e8f0fe; color: #1a73e8; }}
  .type-badge.file {{ background: #f0f0f0; color: #666; }}
  .shares {{ max-width: 400px; }}
  .pill {{ display: inline-block; background: #fff3e0; color: #e65100;
           padding: 2px 8px; border-radius: 12px; font-size: 0.8rem;
           margin: 2px 4px 2px 0; white-space: nowrap; }}
  .pill-danger {{ background: #fde0dc; color: #c62828; font-weight: 600; }}
  .pill-public {{ background: #c62828; color: #fff; font-weight: 700;
                  border: 1px solid #b71c1c; }}
  tr.warning-row {{ background: #fff8f6; border-left: 3px solid #e53935; }}
  tr.warning-row:hover {{ background: #fff0ed; }}
  .owner-ext {{ color: #999; }}
  .ext-badge {{ display: inline-block; background: #f0f0f0; color: #999;
                padding: 1px 6px; border-radius: 4px; font-size: 0.7rem;
                margin-left: 4px; vertical-align: middle; }}
  tr.ext-owner {{ background: #fcfcfc; }}
  .child-arrow {{ color: #bbb; margin-right: 2px; }}
  .child-count {{ display: inline-block; background: #e8f0fe; color: #1a73e8;
                  padding: 1px 6px; border-radius: 4px; font-size: 0.7rem;
                  margin-left: 6px; vertical-align: middle; }}
  .toggle {{ cursor: pointer; display: inline-block; width: 1rem; text-align: center;
             user-select: none; color: #666; font-size: 0.7rem; vertical-align: middle; }}
  .toggle:hover {{ color: #1a73e8; }}
  tr.collapsed {{ display: none; }}
  .filter-bar {{ margin-bottom: 1rem; display: flex; align-items: center; gap: 1rem;
                 flex-wrap: wrap; }}
  .filter-bar label {{ font-size: 0.9rem; cursor: pointer; user-select: none; }}
  .filter-bar input {{ cursor: pointer; }}
  .filter-count {{ font-size: 0.8rem; color: #999; }}
  .filter-bar button {{ padding: 4px 12px; border: 1px solid #ddd; border-radius: 4px;
                        background: #fff; font-size: 0.8rem; cursor: pointer;
                        color: #333; }}
  .filter-bar button:hover {{ background: #f0f0f0; }}
  .footer {{ margin-top: 1.5rem; color: #999; font-size: 0.8rem; }}
</style>
</head>
<body>
<h1>External Sharing Report</h1>
<div class="subtitle">Generated {e(generated)}</div>
<div class="cards">
  <div class="card"><div class="card-value">{len(results)}</div><div class="card-label">Total items</div></div>
  <div class="card"><div class="card-value">{folders}</div><div class="card-label">Folders</div></div>
  <div class="card"><div class="card-value">{files}</div><div class="card-label">Files</div></div>
  <div class="card"><div class="card-value">{users_scanned}</div><div class="card-label">Users scanned</div></div>
  {error_card}
  {allowlist_card}
</div>
<div class="filter-bar">
  <label><input type="checkbox" id="hideExtOwners" onchange="toggleExtOwners()"> Hide externally owned items</label>
  <span class="filter-count">{internal_count} internal-owned, {external_owner_count} external-owned</span>
  <button onclick="collapseAll()">Collapse all</button>
  <button onclick="expandAll()">Expand all</button>
</div>
<table>
<thead><tr><th>Name</th><th>Type</th><th>Owner</th><th>Found in</th><th>External shares</th></tr></thead>
<tbody>
{"".join(rows_html) if rows_html else '<tr><td colspan="5" style="text-align:center;padding:2rem;color:#999;">No externally shared items found.</td></tr>'}
</tbody>
</table>
<div class="footer">Files inside externally shared folders are excluded from this report.</div>
<script>
function toggleExtOwners() {{
  var hide = document.getElementById("hideExtOwners").checked;
  var rows = document.querySelectorAll("tr.ext-owner");
  for (var i = 0; i < rows.length; i++) {{
    rows[i].style.display = hide ? "none" : "";
  }}
}}
function toggleChildren(el) {{
  var targetId = el.getAttribute("data-target");
  var collapsed = el.textContent.trim() === "\u25bc";
  // Find direct children of this parent
  var children = document.querySelectorAll('tr[data-parent="' + targetId + '"]');
  for (var i = 0; i < children.length; i++) {{
    if (collapsed) {{
      children[i].classList.add("collapsed");
      // Also collapse any grandchildren by triggering their toggles
      var childToggle = children[i].querySelector(".toggle");
      if (childToggle && childToggle.textContent.trim() === "\u25bc") {{
        toggleChildren(childToggle);
      }}
    }} else {{
      children[i].classList.remove("collapsed");
      // Restore sub-toggles to expanded state
      var childToggle = children[i].querySelector(".toggle");
      if (childToggle && childToggle.textContent.trim() === "\u25b6") {{
        toggleChildren(childToggle);
      }}
    }}
  }}
  el.textContent = collapsed ? "\u25b6" : "\u25bc";
}}
function collapseAll() {{
  var toggles = document.querySelectorAll(".toggle");
  for (var i = 0; i < toggles.length; i++) {{
    if (toggles[i].textContent.trim() === "\u25bc") {{
      toggleChildren(toggles[i]);
    }}
  }}
}}
function expandAll() {{
  var toggles = document.querySelectorAll(".toggle");
  for (var i = 0; i < toggles.length; i++) {{
    if (toggles[i].textContent.trim() === "\u25b6") {{
      toggleChildren(toggles[i]);
    }}
  }}
}}
</script>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="Audit Google Workspace Drive for externally shared files/folders",
        epilog="First time? Run: %(prog)s --setup",
    )
    parser.add_argument(
        "--domain",
        default=os.environ.get("GDRIVE_DOMAIN"),
        help="Your Google Workspace domain (env: GDRIVE_DOMAIN)",
    )
    parser.add_argument(
        "--admin",
        default=os.environ.get("GDRIVE_ADMIN"),
        help="Super admin email for listing users (env: GDRIVE_ADMIN)",
    )
    parser.add_argument(
        "--credentials",
        default=os.environ.get("GDRIVE_CREDENTIALS"),
        help="Path to service account JSON key file (env: GDRIVE_CREDENTIALS)",
    )
    parser.add_argument(
        "--output",
        default=os.environ.get("GDRIVE_OUTPUT"),
        help="Output base name (env: GDRIVE_OUTPUT, default: external_shares)",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Also generate a CSV report alongside the HTML",
    )
    parser.add_argument(
        "--user",
        default=os.environ.get("GDRIVE_USER"),
        help="Audit a single user only (env: GDRIVE_USER)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        default=os.environ.get("GDRIVE_FORCE", "").lower() in ("1", "true", "yes"),
        help="Overwrite output file without prompting (env: GDRIVE_FORCE)",
    )
    parser.add_argument(
        "--owned-only",
        action="store_true",
        help="Only report items owned by the scanned user (skip files owned by others)",
    )
    parser.add_argument(
        "--personal",
        metavar="CLIENT_SECRETS",
        nargs="?",
        const="setup",
        help="Scan your own Drive using OAuth (no admin needed). "
        "Pass the path to a client secrets JSON file, or combine "
        "with --setup for guided setup.",
    )
    parser.add_argument(
        "--approved",
        metavar="FILE",
        help="Path to a text file with approved email addresses or @domain "
        "patterns (one per line) that should not be flagged as external",
    )
    parser.add_argument(
        "--setup",
        action="store_true",
        help="Interactive setup wizard: creates GCP project, service account, and .env",
    )
    args = parser.parse_args()

    # Load approved list: --approved <file> overrides the default approved.txt
    approved_path = args.approved or DEFAULT_APPROVED_FILE
    approved_domains: list[str] = []
    approved_emails: set[str] = set()
    if os.path.isfile(approved_path):
        try:
            approved_domains, approved_emails = load_approved_file(approved_path)
            total_entries = len(approved_domains) + len(approved_emails)
            print(f"✓ Loaded approved list: {approved_path} ({total_entries} entries)")
        except OSError as exc:
            print(f"❌ Cannot read approved list: {exc}")
            sys.exit(1)
    elif args.approved:
        # User explicitly specified a file that doesn't exist
        print(f"❌ Approved list not found: {args.approved}")
        sys.exit(1)

    if args.setup and args.personal:
        # Personal setup wizard — then run the scan immediately
        client_secrets = interactive_personal_setup()
        args.personal = client_secrets
    elif args.setup:
        interactive_setup()
        return

    # ── Personal mode (OAuth, own Drive only) ──
    if args.personal:
        if args.personal == "setup":
            # Allow: --personal setup (without --setup flag)
            client_secrets = interactive_personal_setup()
            args.personal = client_secrets
        if not os.path.exists(args.personal):
            print(f"\n❌ Client secrets file not found: {args.personal}")
            print("  Download it from: Google Cloud Console → APIs & Services → Credentials")
            print("  Choose 'OAuth client ID' → Application type: Desktop app → Download JSON")
            print("\n  Or run the setup wizard:  --personal --setup")
            sys.exit(1)

        print("=" * 60)
        print("Google Drive — Personal External Sharing Audit")
        print("=" * 60)

        print("\nAuthenticating via OAuth...")
        personal_creds, user_email = get_personal_credentials(args.personal)
        domain = user_email.split("@")[1] if "@" in user_email else ""
        print(f"  Logged in as: {user_email}")
        print(f"  Domain: {domain}")

        # Resolve output name
        if not args.output:
            args.output = user_email.replace("@", "_").replace(".", "_")
        args.output = os.path.splitext(args.output)[0]

        html_path = args.output + ".html"
        if not args.force and os.path.exists(html_path):
            resp = input(f"Output file '{html_path}' already exists. Overwrite? [y/N] ")
            if resp.strip().lower() != "y":
                print("Aborted.")
                sys.exit(0)

        print(f"\nScanning {user_email}'s Drive...")

        if RICH_AVAILABLE:
            console = Console()  # type: ignore[reportPossiblyUnbound]
            with Progress(  # type: ignore[reportPossiblyUnbound]
                SpinnerColumn(),  # type: ignore[reportPossiblyUnbound]
                TextColumn("[progress.description]{task.description}"),  # type: ignore[reportPossiblyUnbound]
                BarColumn(),  # type: ignore[reportPossiblyUnbound]
                MofNCompleteColumn(),  # type: ignore[reportPossiblyUnbound]
                TimeElapsedColumn(),  # type: ignore[reportPossiblyUnbound]
                console=console,
            ) as progress:
                file_task = progress.add_task(f"  {user_email}", total=None)

                def _on_progress(total_files: int) -> None:
                    progress.update(
                        file_task, completed=total_files,
                        description=f"  {total_files:,} files",
                    )

                result = audit_user_drive(
                    "", user_email, domain,
                    progress_callback=_on_progress,
                    credentials=personal_creds,
                    owned_only=args.owned_only,
                    approved_domains=approved_domains,
                    approved_emails=approved_emails,
                )
        else:
            result = audit_user_drive(
                "", user_email, domain,
                credentials=personal_creds,
                owned_only=args.owned_only,
                approved_domains=approved_domains,
                approved_emails=approved_emails,
            )

        all_results = result if result else []
        errors = 0 if result is not None else 1
        users = [user_email]

        # Skip to results (reuse the same output logic below)
        args.domain = domain

        # Jump past the admin-mode scanning block
    else:
        # ── Admin mode (service account with domain-wide delegation) ──

        # Default output base name: use the user email if --user is set
        if not args.output:
            if args.user:
                args.output = args.user.replace("@", "_").replace(".", "_")
            else:
                args.output = "external_shares"
        # Strip any extension the user may have provided — we control the suffixes
        args.output = os.path.splitext(args.output)[0]

        # Validate required args (could come from CLI or .env)
        missing = []
        if not args.domain:
            missing.append("--domain / GDRIVE_DOMAIN")
        if not args.admin:
            missing.append("--admin / GDRIVE_ADMIN")
        if not args.credentials:
            missing.append("--credentials / GDRIVE_CREDENTIALS")
        if missing:
            parser.error(
                f"Missing required config: {', '.join(missing)}\n"
                "  Run --setup for guided first-time configuration, or\n"
                "  set them via CLI flags / .env file (see .env.example)"
            )

        print("=" * 60)
        print("Google Workspace Drive — External Sharing Audit")
        print("=" * 60)

        # ── Step 1: Validate credentials file ──
        print(f"\nChecking credentials: {args.credentials}")
        sa_data = validate_credentials_file(args.credentials)

        # ── Step 2: Check output file ──
        html_path = args.output + ".html"
        if not args.force and os.path.exists(html_path):
            resp = input(f"Output file '{html_path}' already exists. Overwrite? [y/N] ")
            if resp.strip().lower() != "y":
                print("Aborted.")
                sys.exit(0)

        # ── Step 3: Get list of users to audit ──
        if args.user:
            print(f"\nSingle-user mode: {args.user}")
            users = [args.user]
        else:
            users = list_all_users(args.credentials, args.admin, args.domain, sa_data)

        if not users:
            print("\n❌ No users found. Check that --domain is correct.")
            sys.exit(1)

        # ── Step 4: Fetch file counts for progress estimation ──
        _log("Fetching file counts from Reports API...")
        file_counts: dict[str, int | None] = {}
        for user_email in users:
            file_counts[user_email] = get_user_file_count(
                args.credentials, args.admin, user_email
            )
        known = {u: c for u, c in file_counts.items() if c is not None}
        if known:
            _log(f"  Got file counts for {len(known)}/{len(users)} users")
        else:
            _log("  No file counts available — using indeterminate progress")

        # ── Step 5: Audit each user's Drive ──
        all_results: list[dict] = []
        errors = 0

        if RICH_AVAILABLE:
            console = Console()
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                user_task = progress.add_task("Users", total=len(users))
                file_task = progress.add_task("Files", total=None)

                for i, user_email in enumerate(users):
                    est = file_counts.get(user_email)
                    progress.update(user_task, description=f"[bold]{user_email}")
                    progress.update(
                        file_task, completed=0, total=est,
                        description="  scanning...",
                    )

                    def _on_progress(total_files: int) -> None:
                        progress.update(
                            file_task, completed=total_files,
                            description=f"  {total_files:,} files",
                        )

                    result = audit_user_drive(
                        args.credentials, user_email, args.domain,
                        progress_callback=_on_progress,
                        owned_only=args.owned_only,
                        approved_domains=approved_domains,
                        approved_emails=approved_emails,
                    )
                    if result is None:
                        errors += 1
                        console.print(f"  [yellow]⚠ Failed[/yellow]")
                    elif result:
                        all_results.extend(result)
                        console.print(
                            f"  [green]✓[/green] {user_email}: "
                            f"{len(result)} externally shared items"
                        )
                    else:
                        console.print(f"  [green]✓[/green] {user_email}: no external shares")

                    progress.advance(user_task)
                    if i < len(users) - 1:
                        time.sleep(0.5)
        else:
            for i, user_email in enumerate(users, 1):
                print(f"[{i}/{len(users)}] Scanning {user_email}...")
                result = audit_user_drive(args.credentials, user_email, args.domain,
                                         owned_only=args.owned_only,
                                         approved_domains=approved_domains,
                                         approved_emails=approved_emails)
                if result is None:
                    errors += 1
                elif result:
                    all_results.extend(result)
                    print(f"  ✓ Found {len(result)} externally shared items")
                else:
                    print(f"  ✓ No external shares")

                if i < len(users):
                    time.sleep(0.5)

    # ── Step 5: Deduplicate (merging external_shares) and write results ──
    seen: dict[str, dict] = {}
    for r in all_results:
        fid = r["file_id"]
        if fid not in seen:
            seen[fid] = r
        else:
            # Merge external share descriptions from different users' perspectives
            existing = set(seen[fid]["external_shares"].split("; "))
            new = set(r["external_shares"].split("; "))
            merged = existing | new
            seen[fid]["external_shares"] = "; ".join(sorted(merged))
    unique_results = list(seen.values())

    if unique_results:
        fieldnames = [
            "user",
            "owner",
            "file_id",
            "name",
            "type",
            "mime_type",
            "link",
            "external_shares",
        ]
        # Generate HTML report (primary output)
        write_html_report(
            unique_results, html_path, len(users), errors, args.domain,
            allowlist_domains=len(approved_domains),
            allowlist_emails=len(approved_emails),
        )

        # Optionally generate CSV
        csv_path = args.output + ".csv" if args.csv else None
        if csv_path:
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for row in unique_results:
                    writer.writerow({k: sanitize_csv_value(v) for k, v in row.items() if k in fieldnames})

        print(f"\n{'=' * 60}")
        print(f"✓ Done! Found {len(unique_results)} unique externally shared items")
        print(f"  HTML: {html_path}")
        if csv_path:
            print(f"  CSV:  {csv_path}")

        folders = sum(1 for r in unique_results if r["type"] == "folder")
        files = sum(1 for r in unique_results if r["type"] == "file")
        print(f"  Folders: {folders}")
        print(f"  Files:   {files}")
        print(f"  (Files inside externally shared folders were excluded)")
    else:
        # Still generate the HTML report (empty state)
        write_html_report(
            [], html_path, len(users), errors, args.domain,
            allowlist_domains=len(approved_domains),
            allowlist_emails=len(approved_emails),
        )

        print(f"\n{'=' * 60}")
        print("✓ No externally shared files or folders found.")

    if errors:
        print(f"\n⚠ {errors} user(s) could not be scanned (see warnings above)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted — exiting.")
        sys.exit(130)
