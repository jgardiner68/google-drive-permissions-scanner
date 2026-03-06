# gdrive-reporter

Scans every user's Google Drive in your Workspace domain and finds files and folders that are shared with people outside your organisation. It produces an HTML report with clickable links so you can review and fix oversharing.  A CVS file can be created using the options.

**Key features:**

- Scans all users automatically (or a single user with `--user`)
- Smart grouping: if a folder is shared externally, child items are grouped under it so you can fix the parent permission and resolve everything beneath it
- Highlights risky shares: internal-owned files where outsiders have **write** access are flagged in red
- Distinguishes internal vs external owners so you can focus on items you control
- Interactive HTML report with filtering, sorting, and direct links to Google Drive
- Progress bar with real file counts (via the Admin Reports API)

## Quick start

```bash
# Install dependencies
uv sync

# First-time setup (opens browser, walks you through each step to configure read only access)
uv run list_external_shares.py --setup

# Run the audit
uv run list_external_shares.py
```

The setup wizard creates a `.env` file with your configuration, so subsequent runs need no flags.

## Requirements

- Python 3.10+
- [uv](https://docs.astral.sh/uv/) (or pip)
- A Google Workspace domain with Super Admin access
- A Google Cloud service account with domain-wide delegation

## Setup

### Option A: Interactive wizard (recommended)

```bash
uv run list_external_shares.py --setup
```

This walks you through:

1. Entering your domain and admin email
2. Creating a Google Cloud project
3. Enabling the required APIs (Admin SDK, Drive, Reports)
4. Creating a service account and downloading its JSON key
5. Authorizing domain-wide delegation in the Admin Console

### Option B: Manual setup

1. **Create a Google Cloud project** at https://console.cloud.google.com

2. **Enable these APIs** in the project:
   - Admin SDK API
   - Google Drive API

3. **Create a service account** with domain-wide delegation enabled. Download the JSON key file.

4. **Authorize the service account** in Admin Console:
   - Go to **Security > API Controls > Domain-wide Delegation**
   - Click **Add new**
   - Enter the service account's **Client ID** (found in the JSON key as `client_id`)
   - Paste these **OAuth scopes** (comma-separated, no spaces):

   ```
   https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly
   ```

5. **Configure the tool** — either copy `.env.example`:

   ```bash
   cp .env.example .env
   # Edit .env with your domain, admin email, and path to the JSON key
   ```

   Or pass flags directly:

   ```bash
   uv run list_external_shares.py \
       --domain yourdomain.com \
       --admin admin@yourdomain.com \
       --credentials /path/to/service_account.json
   ```

## Usage

```bash
# Scan all users in the domain
uv run list_external_shares.py

# Scan a single user
uv run list_external_shares.py --user alice@yourdomain.com

# Also produce a CSV alongside the HTML report
uv run list_external_shares.py --csv

# Overwrite existing report without prompting
uv run list_external_shares.py --force
```

### Flags

| Flag | Env var | Description |
|------|---------|-------------|
| `--domain` | `GDRIVE_DOMAIN` | Your Google Workspace domain |
| `--admin` | `GDRIVE_ADMIN` | Super Admin email for API delegation |
| `--credentials` | `GDRIVE_CREDENTIALS` | Path to service account JSON key |
| `--output` | `GDRIVE_OUTPUT` | Output base name (default: `external_shares`, or derived from `--user`) |
| `--csv` | | Also generate a CSV report alongside the HTML |
| `--user` | `GDRIVE_USER` | Scan a single user instead of the full domain |
| `--force` | `GDRIVE_FORCE` | Overwrite output without prompting |
| `--setup` | | Interactive first-time setup wizard |

CLI flags override `.env` values.

## Output

The primary output is an **HTML report** (e.g. `external_shares.html`) containing:

- **Summary cards** — total items, folders, files, users scanned, errors
- **Tree view** — child items nested under their externally-shared parent folder
- **Owner column** — shows whether the owner is internal or external to your domain
- **Warning rows** — red highlight when an internal owner's file gives external users write/owner access
- **Filter toggle** — checkbox to hide externally-owned items (which you can't control)
- **Clickable links** — every file and folder name links directly to Google Drive

If you pass `--csv`, a CSV file is also generated with these columns:

| Column | Description |
|--------|-------------|
| `user` | Domain user whose Drive was scanned |
| `owner` | File owner's email |
| `file_id` | Google Drive file ID |
| `name` | File or folder name |
| `type` | `file` or `folder` |
| `mime_type` | Google MIME type |
| `link` | Web URL to the file |
| `external_shares` | Who it's shared with, e.g. `someone@gmail.com (reader); anyone (writer)` |

## API scopes

The tool uses three read-only scopes:

| Scope | Purpose |
|-------|---------|
| `admin.directory.user.readonly` | List users in the domain |
| `drive.readonly` | Read file metadata and permissions |
| `admin.reports.usage.readonly` | Fetch per-user file counts for the progress bar |

No data is modified. The tool cannot change files, permissions, or any settings.

## Troubleshooting

### "Domain-wide delegation error" or "unauthorized_client"

The service account is not authorized for the required scopes.

1. Go to **Admin Console > Security > API Controls > Domain-wide Delegation**
2. Find your service account's Client ID (check the `client_id` field in your JSON key)
3. Make sure all three scopes are listed (comma-separated, no spaces):
   ```
   https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly
   ```
4. Delegation changes can take **up to 24 hours** to propagate, though usually it's a few minutes

### "API not enabled" or "has not been used in project"

The required Google Cloud APIs are not turned on.

1. Go to https://console.cloud.google.com/apis/library
2. Select the project linked to your service account
3. Search for and enable: **Admin SDK API** and **Google Drive API**

### "Invalid grant" or authentication failures

- Verify `--admin` is a **Super Admin** in your Workspace domain (not just a regular admin)
- Check the email address is spelled correctly
- Ensure the service account JSON key hasn't been revoked

### "Access denied listing users"

The `--admin` email doesn't have sufficient privileges.

- The account must be a **Super Admin** — delegated admin roles are not enough
- Verify with: Admin Console > Account > Admin roles

### Progress bar shows spinner instead of percentage

The Reports API file counts are unavailable. This is normal if:

- The `admin.reports.usage.readonly` scope was just added (data takes 24-48h to appear)
- The user account is brand new
- You haven't added the Reports scope to domain-wide delegation

The scan still works — you just won't see a percentage progress bar.

### Per-user scan failures ("Failed" warning)

If individual users fail while others succeed, common causes are:

- User's Drive is suspended or disabled
- User has never logged in (no Drive provisioned)
- API rate limits (the tool retries automatically, but heavy domains may hit limits)

These are logged as warnings and the scan continues with remaining users.

## Security notes

- The service account JSON key contains a private key — keep it restricted (`chmod 600`)
- The `.env` file and JSON credentials are excluded from git via `.gitignore`
- Output files (HTML/CSV) may contain sensitive information about your organisation's file sharing and are also gitignored
- The script uses **read-only** API scopes and cannot modify any files or permissions
- CSV output sanitises values to prevent formula injection
