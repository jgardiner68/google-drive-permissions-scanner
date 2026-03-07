# gdrive-reporter

Finds files and folders in Google Drive that are shared outside your organisation and produces an HTML report with clickable links so you can review and fix oversharing. A CSV file can also be created using `--csv`.

The tool has two modes:

| Mode | Who it's for | What it scans | Requires admin? |
|------|-------------|---------------|-----------------|
| **Personal** | Any user | Your own Drive | No — just an OAuth login |
| **Admin** | Workspace Super Admins | Any user or the whole domain | Yes — service account with delegation |

**Key features:**

- **Personal mode** — scan your own Drive to find what you're sharing externally. Use `--owned-only` to limit the report to files you actually own (skips files others have shared with you)
- **Admin mode** — scan a single user (`--user`) or every user in the domain automatically
- Collapsible tree grouping: if a folder is shared externally, child items are grouped under it with ▼/▶ toggles so you can collapse sections and focus on what matters
- Visual risk levels: public "anyone with the link" shares are highlighted in solid red, named external users with write access in light red, other external shares in orange
- Distinguishes internal vs external file owners so you can focus on items you control
- Approved list: edit `approved.txt` to exclude trusted domains (Google service accounts included by default)
- Interactive HTML report with filtering, sorting, and direct links to Google Drive
- Progress bar with real file counts (via the Admin Reports API)

## Quick start

```bash
uv sync

# Personal mode — scan your own Drive (no admin needed)
uv run list_external_shares.py --personal --setup

# Admin mode — scan the whole domain (requires Super Admin)
uv run list_external_shares.py --setup
```

Each setup wizard walks you through configuration step by step, opening the right pages in your browser.

## Requirements

- Python 3.10+
- [uv](https://docs.astral.sh/uv/) (or pip)
- **Personal mode**: Just a Google Cloud project with an OAuth client ID — no admin access needed
- **Admin mode**: A Google Workspace domain with Super Admin access and a service account with domain-wide delegation

## Personal mode (scan your own Drive)

If you don't have admin access to your Workspace domain, you can still scan your own Drive using personal mode. This uses a standard OAuth login — no service account or admin privileges required.

### Setup wizard (recommended)

```bash
uv sync
uv run list_external_shares.py --personal --setup
```

This walks you through creating a Google Cloud project, enabling the Drive API, configuring the OAuth consent screen, and downloading the client secrets JSON — opening each page in your browser.

### Manual setup

If you prefer to do it yourself:

1. Go to https://console.cloud.google.com and create a project (or use an existing one)
2. Enable the **Google Drive API** (APIs & Services → Library → search "Google Drive API")
3. Configure the **OAuth consent screen** (APIs & Services → OAuth consent screen):
   - User type: **Internal** (if Workspace) or **External** (personal Gmail)
   - App name: anything you like (e.g. "Drive Audit")
   - Add scope: `drive.readonly`
   - If External, add your email as a test user
4. Create an **OAuth client ID** (APIs & Services → Credentials → Create Credentials):
   - Application type: **Desktop app**
   - Download the JSON file (e.g. `client_secret_xxxxx.json`)

### Run

```bash
uv run list_external_shares.py --personal /path/to/client_secret.json
```

On first run this opens your browser to log in and authorize read-only access (SSO works normally). The token is saved locally (`.gdrive_personal_token.json`) so subsequent runs don't need the browser.

Your domain is detected automatically from your email address.

## Admin mode setup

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

## Usage examples

| What you want to do | Command |
|----------------------|---------|
| **Personal mode** | |
| Scan your own Drive | `uv run list_external_shares.py --personal /path/to/client_secret.json` |
| Scan only files you own (skip files others shared with you) | `uv run list_external_shares.py --personal /path/to/client_secret.json --owned-only` |
| Run the guided setup wizard first | `uv run list_external_shares.py --personal --setup` |
| **Admin mode** | |
| Scan every user in the domain | `uv run list_external_shares.py` |
| Scan a single user | `uv run list_external_shares.py --user alice@yourdomain.com` |
| Scan a single user, only their owned files | `uv run list_external_shares.py --user alice@yourdomain.com --owned-only` |
| Run the guided setup wizard first | `uv run list_external_shares.py --setup` |
| **Either mode** | |
| Exclude trusted emails/domains from the report | `uv run list_external_shares.py --approved approved.txt` |
| Also produce a CSV alongside the HTML report | `uv run list_external_shares.py --csv` |
| Overwrite existing report without prompting | `uv run list_external_shares.py --force` |

### Flags

| Flag | Env var | Description |
|------|---------|-------------|
| `--personal` | | Scan your own Drive via OAuth (pass path to client secrets JSON) |
| `--owned-only` | | Only report items owned by the scanned user |
| `--domain` | `GDRIVE_DOMAIN` | Your Google Workspace domain (admin mode) |
| `--admin` | `GDRIVE_ADMIN` | Super Admin email for API delegation (admin mode) |
| `--credentials` | `GDRIVE_CREDENTIALS` | Path to service account JSON key (admin mode) |
| `--user` | `GDRIVE_USER` | Scan a single user instead of the full domain |
| `--output` | `GDRIVE_OUTPUT` | Output base name (default: `external_shares`, or derived from `--user`) |
| `--csv` | | Also generate a CSV report alongside the HTML |
| `--approved` | | Path to a text file of approved emails/domains to exclude (see below) |
| `--force` | `GDRIVE_FORCE` | Overwrite output without prompting |
| `--setup` | | Interactive setup wizard (combine with `--personal` for personal mode setup) |

CLI flags override `.env` values.

## Output

The primary output is an **HTML report** (e.g. `external_shares.html`) containing:

- **Summary cards** — total items, folders, files, users scanned, errors
- **Collapsible tree view** — child items nested under their externally-shared parent folder, with ▼/▶ toggles to collapse and expand sections (plus Collapse all / Expand all buttons)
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

## Approved list

The included `approved.txt` file lists email domains that should **not** be flagged as external (e.g. Google service accounts like `@gserviceaccount.com`). It is loaded automatically from the same directory as the script.

Edit `approved.txt` to add your own trusted domains or addresses:

```text
# Formats supported:
@subsidiary.com              # exclude all @subsidiary.com addresses
partner@trusted-vendor.com   # exclude this exact email
```

- **Domain** — `@example.com` excludes all addresses ending in `@example.com`
- **Full email** — `partner@example.com` excludes that exact address
- Lines starting with `#` are comments

To use a different file, pass `--approved`:

```bash
uv run list_external_shares.py --approved /path/to/custom_approved.txt
```

## API scopes

**Admin mode** uses three read-only scopes (via service account delegation):

| Scope | Purpose |
|-------|---------|
| `admin.directory.user.readonly` | List users in the domain |
| `drive.readonly` | Read file metadata and permissions |
| `admin.reports.usage.readonly` | Fetch per-user file counts for the progress bar |

**Personal mode** uses two scopes (via user OAuth consent):

| Scope | Purpose |
|-------|---------|
| `drive.readonly` | Read your file metadata and permissions |
| `userinfo.email` | Detect your email and domain |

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

### Personal mode: "Access blocked" or "Error 403: access_denied"

The OAuth consent screen is not configured correctly.

- If using **External** user type, add your email as a test user under the OAuth consent screen settings
- Make sure the `drive.readonly` scope is added to the consent screen
- If the app is in "Testing" status, only test users can log in — this is fine for personal use

### Personal mode: "File not found" for client secrets

Make sure you downloaded the **OAuth client ID** JSON (not the service account key). It should look like `client_secret_xxxxx.apps.googleusercontent.com.json` and contain a `"installed"` key.

### Per-user scan failures ("Failed" warning)

If individual users fail while others succeed, common causes are:

- User's Drive is suspended or disabled
- User has never logged in (no Drive provisioned)
- API rate limits (the tool retries automatically, but heavy domains may hit limits)

These are logged as warnings and the scan continues with remaining users.

## Running tests

```bash
uv sync --group dev
uv run pytest -v
```

Tests cover permission filtering, approved-list parsing, folder ancestry detection, and CSV sanitisation — all without needing Google API access.

## Security notes

- The service account JSON key contains a private key — keep it restricted (`chmod 600`)
- The `.env` file, JSON credentials, and personal OAuth token are excluded from git via `.gitignore`
- Output files (HTML/CSV) may contain sensitive information about your organisation's file sharing and are also gitignored
- The script uses **read-only** API scopes and cannot modify any files or permissions
- CSV output sanitises values to prevent formula injection
- In personal mode, the saved token (`.gdrive_personal_token.json`) grants read-only access to your Drive — delete it to revoke
