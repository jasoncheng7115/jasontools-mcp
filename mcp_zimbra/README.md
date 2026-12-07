# Zimbra MCP Server

**Version:** 1.18.0
**Author:** Jason Cheng (co-created with Claude Code)
**License:** MIT
**Last Updated:** 2026-12-07
**Repository:** [github.com/jasoncheng7115/jasontools-mcp](https://github.com/jasoncheng7115/jasontools-mcp)
**Language:** [English](README.md) · [繁體中文](README_zh-TW.md)

FastMCP-based integration for Zimbra Collaboration Suite, providing comprehensive email system monitoring and administration capabilities through natural language interactions.

---

## 📋 Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Available Tools](#available-tools)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Version History](#version-history)
- [Contributing](#contributing)
- [License](#license)

---

## ✨ Features

### Core Capabilities

- **Account Management** - View info, quota, aliases, unlock accounts, list/count accounts
- **Distribution Lists** - Query DL information and member lists
- **Mail Queue Monitoring** - Statistics, message listing, search capabilities
- **Server Monitoring** - Service status, health checks, server inventory
- **Mailbox Statistics** - Storage analysis and usage rankings
- **System Health** - Comprehensive health diagnostics and reporting

### Key Features

- 🔐 Secure SOAP API integration with authentication
- ⚡ Smart caching system with configurable TTL
- 🔄 Automatic retry mechanism with exponential backoff
- 📊 Real-time service status monitoring
- 🛡️ Safety checks (e.g., unlockAccount only works on locked accounts)
- 🌐 Multi-server support
- 📝 Detailed logging and debugging capabilities

---

## 🔐 Authentication Modes

mcp_zimbra supports two authentication modes:

### Admin Mode (61 base + 25 mail_read)

Full access to all Zimbra administration tools. Mail read tools require `ZIMBRA_ENABLE_MAIL_READ=true`.

```bash
export ZIMBRA_ADMIN_URL="https://mail.example.com:7071/service/admin/soap"
export ZIMBRA_ADMIN_USER="admin@example.com"
export ZIMBRA_ADMIN_PASS="admin_password"
export ZIMBRA_ENABLE_MAIL_READ="true"   # Optional: enable mail read tools
```

### User Mode (15 base + 23 mail_read)

Personal mailbox access only. Authenticates as a regular user via the web client API.

```bash
export ZIMBRA_MAIL_URL="https://mail.example.com"
export ZIMBRA_USER_EMAIL="user@example.com"
export ZIMBRA_USER_PASS="user_password"
export ZIMBRA_ENABLE_MAIL_READ="true"   # Optional: enable mail read tools
```

### Feature Toggle: Mail Read

`ZIMBRA_ENABLE_MAIL_READ` controls the mailbox tools - mail, attachments, calendar and tasks (default: `false`). The core ones:

| Tool | Description |
|------|-------------|
| `searchMail` | Search mailbox by subject/sender/recipient/date/content |
| `getMailDetail` | Get full message content, headers, attachment list |
| `getConversation` | Get all messages in a conversation thread |
| `listFolders` | List mailbox folders, each with its direct `subfolder_count` |
| `getMailAttachment` | Attachment as a one-time download link (HTTP), base64, or saved file; pick by part ID or file-name pattern |

**User Mode Tools (always available):**
| Category | Tools |
|----------|-------|
| Mail Write | saveDraft, listDrafts, deleteDraft, searchContacts |
| Directory | searchGal |
| Trace | 6 jt_zmmsgtrace tools (if configured) |
| System | health_check, clear_cache, cache_stats, getVersionInfo |

**Claude Desktop (User Mode):**
```json
{
  "mcpServers": {
    "zimbra_user": {
      "command": "python3",
      "args": ["/path/to/mcp_zimbra/mcp_zimbra.py"],
      "env": {
        "ZIMBRA_MAIL_URL": "https://mail.example.com",
        "ZIMBRA_USER_EMAIL": "user@example.com",
        "ZIMBRA_USER_PASS": "password"
      }
    }
  }
}
```

> **Note**: If both admin and user credentials are provided, admin mode takes priority.

---

## 📦 Requirements

### System Requirements

- **Python**: 3.8 or higher
- **Zimbra**: 8.x, 9.x, or 10.x (tested on 10.1.10 FOSS)
- **Network**: HTTPS access to Zimbra Admin API (default port 7071)

### Python Dependencies

```bash
pip install mcp requests urllib3
```

Or use the provided requirements (if available):
```bash
pip install -r requirements.txt
```

---

## 🚀 Installation

### 1. Clone or Download

```bash
cd /path/to/your/mcp/servers/
git clone <repository-url> mcp_zimbra
# or download and extract the files
```

### 2. Install Dependencies

```bash
cd mcp_zimbra
pip install mcp requests urllib3
```

### 3. Configure Environment Variables

```bash
export ZIMBRA_ADMIN_URL="https://mail.example.com:7071/service/admin/soap"
export ZIMBRA_ADMIN_USER="admin@example.com"
export ZIMBRA_ADMIN_PASS="your_admin_password"
```

Optional environment variables:
```bash
export ZIMBRA_VERIFY_SSL=false          # Disable SSL verification (not recommended for production)
export ZIMBRA_CACHE_DURATION=300        # Cache TTL in seconds (default: 300)
export ZIMBRA_REQUEST_TIMEOUT=30        # API timeout in seconds (default: 30)
export ZIMBRA_RETRY_ATTEMPTS=3          # Retry attempts (default: 3)
```

Optional jt_zmmsgtrace integration (for mail tracing):
```bash
export JT_ZMMSGTRACE_URL="http://localhost"      # jt_zmmsgtrace base URL (default: http://localhost)
export JT_ZMMSGTRACE_PORT="8989"                 # jt_zmmsgtrace port (default: 8989)
export JT_ZMMSGTRACE_API_KEY="your-api-key"      # jt_zmmsgtrace API key (required for mail tracing)
```

**Note**: Mail tracing tools (jt_zmmsgtrace_*) will only be available if JT_ZMMSGTRACE_API_KEY is configured.

### 4. Configure Claude Desktop

Add to your Claude Desktop MCP configuration file (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "zimbra_mail1": {
      "command": "python3",
      "args": ["/path/to/mcp_zimbra/mcp_zimbra.py"],
      "env": {
        "ZIMBRA_ADMIN_URL": "https://mail.example.com:7071/service/admin/soap",
        "ZIMBRA_ADMIN_USER": "admin@example.com",
        "ZIMBRA_ADMIN_PASS": "your_admin_password",
        "ZIMBRA_VERIFY_SSL": "false",
        "JT_ZMMSGTRACE_URL": "http://localhost",
        "JT_ZMMSGTRACE_PORT": "8989",
        "JT_ZMMSGTRACE_API_KEY": "your-secure-api-key-here-change-me"
      }
    }
  }
}
```

**Note**: The jt_zmmsgtrace settings are optional. If not configured, mail tracing tools will not be available, but all other Zimbra tools will work normally.

**Important**: Restart Claude Desktop after modifying the configuration.

---

## ⚙️ Configuration

### Configuration Priority

The server uses the following priority for configuration:

1. **Command-line arguments** (highest priority)
2. **Environment variables**
3. **Default values** (lowest priority)

### Configuration Options

#### Zimbra Configuration (Required)

| Parameter | Environment Variable | Default | Description |
|-----------|---------------------|---------|-------------|
| Admin URL | `ZIMBRA_ADMIN_URL` | Required | Zimbra Admin SOAP API endpoint |
| Admin User | `ZIMBRA_ADMIN_USER` | Required | Admin account username |
| Admin Password | `ZIMBRA_ADMIN_PASS` | Required | Admin account password |
| SSL Verification | `ZIMBRA_VERIFY_SSL` | `true` | Enable/disable SSL certificate verification |
| Cache Duration | `ZIMBRA_CACHE_DURATION` | `300` | Cache TTL in seconds |
| Request Timeout | `ZIMBRA_REQUEST_TIMEOUT` | `30` | API request timeout in seconds |
| Retry Attempts | `ZIMBRA_RETRY_ATTEMPTS` | `3` | Number of retry attempts for failed requests |

#### jt_zmmsgtrace Configuration (Optional - for Mail Tracing)

| Parameter | Environment Variable | Default | Description |
|-----------|---------------------|---------|-------------|
| Base URL | `JT_ZMMSGTRACE_URL` | `http://localhost` | jt_zmmsgtrace service base URL |
| Port | `JT_ZMMSGTRACE_PORT` | `8989` | jt_zmmsgtrace service port |
| API Key | `JT_ZMMSGTRACE_API_KEY` | (none) | API key for authentication (required for mail tracing) |

**Note**: If `JT_ZMMSGTRACE_API_KEY` is not set, the 6 mail tracing tools will not be available, but all other Zimbra tools will function normally.

---

## 💻 Usage

### Through Claude Desktop

Once configured, you can interact with Zimbra through natural language:

```
請查詢 user@example.com 的帳號資訊
請查看 mail.example.com 伺服器的健康狀況
請解鎖 locked_user@example.com 帳號
請列出所有郵件佇列中的訊息
```

With `ZIMBRA_ENABLE_MAIL_READ=true`, mail, calendar and tasks become available:

```
請找 user@example.com 信箱裡主旨含「報價」、2026-01-01 之後的信，列 20 筆
user@example.com 這週有哪些會議？
user@example.com 下週三下午有空嗎？
「Ceph 建置」那場會議有誰參加？他們回覆了嗎？
user@example.com 的待辦事項裡，還沒完成、且今年到期的有哪些？
```

Every mail, calendar and task tool takes an explicit `account` parameter — in
admin mode the server reaches the mailbox by admin delegation, so it has no
notion of "my" mailbox and will not guess.

### Direct Command Line (for testing)

```bash
cd /path/to/mcp_zimbra
python3 mcp_zimbra.py
```

### SSE Mode

Run as an SSE server for Chatbox / legacy MCP clients:

```bash
python3 mcp_zimbra.py --transport sse --host 0.0.0.0 --port 8010 --api-key "your-api-key"
```

Endpoints (same port):
- `http://<host>:<port>/sse` — legacy SSE, for clients that only speak SSE
- `http://<host>:<port>/mcp` — Streamable HTTP (since v1.10.1). **Prefer this** for any
  client that supports it (Claude Code: `"type": "http"`). SSE clients that auto-reconnect
  after a dropped connection (laptop sleep, network blip) get a fresh session without
  re-sending `initialize`, after which every call fails with `-32602 Invalid request
  parameters`. Streamable HTTP here is stateless, so there is no session to lose.

### Streamable HTTP Mode

Run as an HTTP server for modern MCP clients:

```bash
python3 mcp_zimbra.py --transport streamable-http --host 0.0.0.0 --port 8000 --api-key "your-api-key"
```

Endpoint: `http://<host>:<port>/mcp` (stateless — no session is kept between requests)

| Parameter | Default | Description |
|-----------|---------|-------------|
| `--transport` | `stdio` | `stdio`, `sse`, or `streamable-http` |
| `--host` | `127.0.0.1` | HTTP listen address (sse / streamable-http) |
| `--port` | `8000` | HTTP listen port (sse / streamable-http) |
| `--api-key`, `-k` | *(none)* | API key for SSE/HTTP auth (or `MCP_API_KEY` env var) |

---

## 🛠️ Available Tools

### Account Management (6 tools)

| Tool | Description |
|------|-------------|
| `getAccountInfo` | Get account information (quota, status, creation date, etc.) plus `login_state`: whether the account can log in and why not |
| `getAccountQuota` | Get account quota and usage statistics |
| `getAccountAliases` | Get all aliases for an account |
| `unlockAccount` | Unlock a locked account (only works on locked accounts) |
| `getAllAccounts` | List all accounts with filtering and pagination |
| `getAccountCount` | Count accounts by domain or status |

### Distribution Lists (3 tools)

| Tool | Description |
|------|-------------|
| `getDLInfo` | Get distribution list information |
| `getDLMembers` | Get distribution list members with pagination |
| `getAllDistributionLists` | List all distribution lists with domain filtering and pagination |

### Mail Queue (3 tools)

| Tool | Description |
|------|-------------|
| `getQueueStat` | Get mail queue statistics by server |
| `getQueueList` | List messages in mail queue (sender, recipients, reason) |
| `searchMailQueue` | Search mail queue by sender or recipient |

### Statistics (2 tools)

| Tool | Description |
|------|-------------|
| `getMailboxStats` | Get mailbox statistics across all servers |
| `getQuotaUsage` | **⚡ FAST** - Get account quota usage with sorting (single API call) |

### System & Domain (9 tools)

| Tool | Description |
|------|-------------|
| `getServerList` | Get list of all Zimbra servers |
| `getServerStatus` | Get real-time service status for servers |
| `getActiveSessions` | Active sessions per protocol (SOAP/web/mobile, IMAP, POP3, admin); session list and per-account grouping |
| `getDomainList` | Get list of all email domains |
| `getDomainInfo` | Get detailed domain information |
| `getCOSList` | Get list of Class of Service definitions |
| `getCOSInfo` | Get detailed COS info with regex attribute filtering and pagination |
| `countAccountByCOS` | **⚡ NEW** - Count accounts by COS with statistics |
| `getVersionInfo` | Mailbox service build plus the installed release and patch packages (host agent) |

### Rights & Permissions (3 tools)

| Tool | Description |
|------|-------------|
| `getGrants` | Rights granted on a target; without a name: every domain/COS/server, the global target, or one grantee everywhere |
| `checkRight` | **⚡ NEW** - Check if a grantee has a specific right on a target |
| `getDelegates` | **⚡ NEW** - Query delegate settings for an account |

### Bulk Audit (5 tools)

| Tool | Description |
|------|-------------|
| `getAllDelegations` | List all sendAs/sendOnBehalfOf delegation rights in one call |
| `getAllForwardings` | List all accounts with mail forwarding rules |
| `getAllOutOfOffice` | List all accounts with out-of-office auto-reply enabled |
| `getInactiveAccounts` | List accounts inactive for N+ days |
| `searchByAttribute` | Generic LDAP filter search. Only values stored on the entry match; warns when a COS matches (inherited values are not found) |

### Security Response (6 tools, admin)

Write tools are dry runs unless `confirm=true`; every confirmed change goes to the audit log.

| Tool | Description |
|------|-------------|
| `endSessions` | Log an account out everywhere: invalidates all its auth tokens (web, mobile, API) |
| `lockAccount` | Lock an account (optionally ending its sessions); undo with `unlockAccount` |
| `setPasswordMustChange` | Force a password change at next login (warns when the domain uses external LDAP/AD) |
| `searchLoginHistory` | Logins, failures, lockouts with client IP, protocol and client from `audit.log`, with per-account/IP statistics (host agent); directory lockout data otherwise |
| `auditPrivilegedAccounts` | Admin accounts and groups, `adminLoginAs` / `loginAs` grants, admins without recent logins |
| `getEffectiveAttr` | The value an account really uses and where it comes from (account, COS, domain, global) |

### Cross-Mailbox (2 tools, admin + mail_read)

| Tool | Description |
|------|-------------|
| `searchAllMailboxes` | Find the same message in every mailbox by Message-ID, sender, subject or query (read only) |
| `removeMessages` | Move those messages to Trash (default) or delete them for good; dry run first, `expected_count` aborts if the matches changed |

### Server Administration (9 tools, admin)

| Tool | Description |
|------|-------------|
| `getGlobalConfig` | Global configuration attributes matching a regex (secrets redacted) |
| `getServerConfig` | A server's attributes matching a regex, with or without inherited values |
| `getPatchLevel` | Installed release (`zmcontrol -v`), patch packages, component versions, patch history (host agent) |
| `getCertificateInfo` | Certificate per service: subject, SAN, issuer, expiry, days left, same cert everywhere |
| `queueAction` | Hold / release / requeue / delete queued messages by id, sender or recipient (dry run) |
| `getServerStats` | Java heap, connections, caches, SOAP latency; host load, memory, disk (host agent) |
| `getLicenseInfo` | Network Edition license type, validity, account limits and usage |
| `getBackupStatus` | Network Edition backups: recent runs, results, backup disk space and target |
| `getTwoFactorStatus` | 2FA per account and COS, accounts with app-specific passwords |

> **Host agent:** `searchLoginHistory`, `getPatchLevel`, the certificate files and host load/disk come
> from jt_zmmsgtrace 2.4.3 or later on the mail server (`/api/audit`, `/api/hostinfo`, `/api/certs`).
> These endpoints refuse to answer while the jt_zmmsgtrace API key is still its shipped placeholder:
> set `JT_ZMMSGTRACE_API_KEY` there (for example in a root-only systemd `EnvironmentFile`).

### Mail Search (12 tools)

| Tool | Description |
|------|-------------|
| `searchMail` | Search by subject (one word also matches inside longer tokens) / sender / recipient / body / date / `since` (to the second) / attachment file name; folder with optional subfolders; each result has folder_path and snippet |
| `getMailDetail` | Full message: headers, plain-text body (HTML converted), `body_latest` without quoted history, optional HTML, attachment list |
| `getMailDetails` | **⚡ NEW** - Up to 50 messages in one call |
| `getConversation` | All messages in a thread, plus `reply_state`: who wrote last, and whether it is waiting for my reply (aliases count as me) |
| `getMailAttachment` | **⚡ UPDATED** - Attachment as a one-time download link (HTTP transports, 10 min, fetch with curl), base64 (≤10 MB) or saved file; `filename_pattern` (e.g. `*-A4.pdf`) instead of a part ID; `filename` to rename |
| `getAttachmentText` | **⚡ NEW** - Text of a PDF (text layer, or OCR `chi_tra+eng` for scans), image (OCR) or text attachment |
| `waitForMail` | **⚡ NEW** - Wait until a mail from a sender / with a subject arrives (polls, up to 10 min) |
| `listFolders` | List mailbox folders with optional keyword filter; each folder has `subfolder_count` |
| `saveDraft` | **⚡ UPDATED** - Save new email or reply/forward as draft for review (nothing is sent); plain text or HTML (`body_html`); optional default signature (`include_signature`); attachments as base64 or taken from another message |
| `listDrafts` | **⚡ NEW** - Drafts in the Drafts folder, newest first, with ids, recipients and a snippet |
| `deleteDraft` | **⚡ NEW** - Move drafts to Trash (not a permanent delete); only drafts in Drafts are accepted, otherwise nothing is deleted; `dry_run` |
| `searchContacts` | Search user's personal address book / contacts |

`saveDraft` writes a plain-text draft unless `body_html` is given; HTML tags put in `body`
show up literally. With `body_html` the draft is `multipart/alternative`: the HTML part is
`body_html`, the text part is `body` when given, otherwise text converted from the HTML. A
reply or forward then quotes the original as HTML: a From / To / Sent / Subject header and
the original body in a blockquote (replies) or below a "Forwarded message" line (forwards),
close to what Zimbra web produces. Plain-text drafts keep the `> ` quoting.
`include_signature=true` (default `false`) inserts the account's default signature between
the new text and the quote; replies and forwards use the reply/forward signature when the
account has one set. If the account has no signature the draft is saved without one and the
result has `signature: null`. Attachments can be combined with HTML; Zimbra nests the
`multipart/alternative` body and the files in `multipart/mixed`.

`saveDraft(draft_id=...)` replaces an existing draft in place and keeps its id. Only drafts in
the Drafts folder are accepted. The whole draft is rewritten, so pass every field to keep
(`to`, `cc`, `bcc`, `subject`, `body`). The reply/forward link and the attachments carry over
unless given again (`attachments=[]` removes them), and the original is quoted again.
`deleteDraft` only moves drafts to Trash, and refuses the whole call if any id is not a draft
in Drafts. There is still no tool that sends mail.

Every tool refuses arguments it does not declare and lists the valid ones (since v1.14.0).
Before that, an unknown argument was dropped silently: `createAppointment(description=...)`
created an appointment with no text. `description` is now accepted as an alias of `notes`.

### Mail Organize (2 tools)

| Tool | Description |
|------|-------------|
| `createFolder` | **⚡ NEW** - Create a mail folder under a parent given by exact path or id; returns the existing folder (`created=false`) if the name is already there; `dry_run` |
| `moveMail` | **⚡ NEW** - Move one or more messages to a folder (exact path or id), optionally creating the last level (`create_if_missing`); `dry_run`; result read back from Zimbra |

Folder references are exact: a full path such as `/Inbox/Projects 2` or a folder id, never a
fuzzy match, so mail cannot land in a similarly named folder. Trash and Junk are refused as
targets, and there are no delete tools. When the parent folder has
`ZIMBRA_FOLDER_DISPLAY_LIMIT` subfolders or more (default 100: Zimbra webmail shows that many
and hides the rest behind "Show remaining folders"), the result carries a `warning`
suggesting a new parent; nothing is blocked. Both tools are recorded in `ZIMBRA_AUDIT_LOG`.

### Calendar & Tasks (15 tools)

| Tool | Description |
|------|-------------|
| `searchCalendar` | **⚡ NEW** - Appointments in a date range, all calendars or one folder; expands recurring events |
| `getAppointment` | **⚡ NEW** - One appointment in full: description, attendees with reply status, recurrence, attachments |
| `createAppointment` | **⚡ NEW** - Create a personal appointment: subject, start/end, location, notes (or `description`), calendar, all-day, reminder |
| `updateAppointment` | **⚡ NEW** - Change subject, time, location, notes (or `description`) or reminder of a personal appointment; `dry_run` |
| `deleteAppointment` | **⚡ NEW** - Delete a personal appointment (`confirm=true`; otherwise a preview) |
| `searchTasks` | **⚡ UPDATED** - Tasks filtered by task list, status (several, `open`, or Chinese names), priority, tags (any or all) and due-date range; returns start and due dates, location, priority, percent complete, tags |
| `getTask` | **⚡ NEW** - One task in full: notes (text and HTML), reminder, attachments, categories and X-properties |
| `createTask` | **⚡ NEW** - Create a task: subject, location, priority, task list, status, percent complete, start/due dates, reminder, notes (text or HTML), attachments, tags (missing tags are created); a retry with the same subject returns the existing task |
| `updateTask` | **⚡ NEW** - Partial update: only the fields you pass change; `append_notes` adds a dated progress line at the top (newest first, `---` above the original notes); add or remove attachments; set, add or remove tags; move to another list |
| `moveTask` | **⚡ NEW** - Move tasks to another task list |
| `deleteTask` | **⚡ NEW** - Move tasks to Trash (`dry_run` defaults to true) |
| `listTaskFolders` | **⚡ NEW** - Task lists with their task counts |
| `createTaskFolder` | **⚡ NEW** - Create a task list |
| `listTags` | **⚡ NEW** - The account's tags with colors and item counts (the same tags the web client uses) |
| `createTag` | **⚡ NEW** - Create a tag with a color; an existing tag is returned unchanged |

Calendar writes default to the main `Calendar`. Changing or deleting an appointment in any
other calendar (a shared or family calendar) needs `allow_other_calendar=true`, and
appointments with attendees are refused, because changing them would email the attendees.
Calendar and draft writes are recorded in `ZIMBRA_AUDIT_LOG`
(default `~/.local/state/mcp_zimbra/audit.jsonl`).

Task writes: every call takes `account` and supports `dry_run`, and the result is read back
from Zimbra. `updateTask` rewrites the task from its current values plus the fields you pass,
so changes made by other clients are kept, including categories and X-properties (for example
a kanban plugin's column). Recurring tasks and tasks assigned to other people are refused.
Zimbra keeps a start date only together with a due date, so a start date alone is refused.
Task writes are recorded in `ZIMBRA_AUDIT_LOG` as well.

`getAttachmentText` needs `pdftotext` / `pdfinfo` (poppler-utils) on the server, and
`tesseract` with the `chi_tra` language for OCR (`apt install poppler-utils tesseract-ocr
tesseract-ocr-chi-tra`).

Appointments and tasks are calendar items, not messages, so `searchMail` can never
return them. The calendar and task tools use `types="appointment"` / `types="task"` against the
same admin-delegated mail API and are gated by the same `ZIMBRA_ENABLE_MAIL_READ` flag.

`date_from` / `date_to` on `searchCalendar` are sent as SOAP attributes, so they apply
together with `query`. Since v1.11.0 `searchMail` also combines `query` with every other
filter (sender, dates, folder, ...) instead of letting `query` replace them.

`createAppointment` creates an appointment with no attendees, so no invitations are
sent. Times are local to `timezone` (default `Asia/Taipei`). If the same calendar
already has an appointment with the same subject starting at the same time, that one is
returned with `status: "exists"` instead of creating a second copy, so a retried call is
safe; pass `allow_duplicate=true` to create anyway. The result is read back with
`getAppointment`.

### Directory & Search (1 tool)

| Tool | Description |
|------|-------------|
| `searchGal` | Search Global Address List (GAL) |

### Advanced DL Features (1 tool)

| Tool | Description |
|------|-------------|
| `getDLMembership` | **⚡ NEW** - Query which DLs an account/DL belongs to (nested relations) |

### Mail Tracing (6 tools)

Registered only when `JT_ZMMSGTRACE_API_KEY` is configured. These query the
separate jt_zmmsgtrace service rather than Zimbra's SOAP API.

| Tool | Description |
|------|-------------|
| `jt_zmmsgtrace_search` | Free-form search across the message trace log |
| `jt_zmmsgtrace_search_by_sender` | Trace messages from a sender |
| `jt_zmmsgtrace_search_by_recipient` | Trace messages to a recipient |
| `jt_zmmsgtrace_search_by_message_id` | Trace one message by Message-ID |
| `jt_zmmsgtrace_search_by_host` | Trace messages handled by a given host |
| `jt_zmmsgtrace_search_by_time` | Trace messages within a time window |

### Utilities (3 tools)

| Tool | Description |
|------|-------------|
| `health_check` | Comprehensive system health diagnostics |
| `clear_cache` | Clear all cached API responses |
| `cache_stats` | Get cache usage statistics |

**Total: 88 tools in admin mode** (61 base + 27 mail_read) — 6 Account + 3 Distribution Lists + 3 Mail Queue + 2 Statistics + 9 System + 3 Rights + 5 Bulk Audit + 6 Security Response + 2 Cross-Mailbox† + 9 Server Administration + 12 Mail Search (8† + saveDraft, listDrafts, deleteDraft, searchContacts) + 2 Mail Organize† + 15 Calendar & Tasks† + 1 Directory + 1 Advanced DL + 3 Utilities + 6 jt_zmmsgtrace
**Total: 40 tools in user mode** (15 base + 25 mail_read) — 12 Mail Search + 2 Mail Organize† + 15 Calendar & Tasks† + 1 Directory + 3 Utilities + 1 Version + 6 jt_zmmsgtrace

†Mail Read tools require `ZIMBRA_ENABLE_MAIL_READ=true`

---

## 🧪 Testing

### Quick Health Check

```bash
cd /path/to/mcp_zimbra

# Set environment variables
export ZIMBRA_ADMIN_URL="https://mail.example.com:7071/service/admin/soap"
export ZIMBRA_ADMIN_USER="admin@example.com"
export ZIMBRA_ADMIN_PASS="your_password"

# Run status test
python3 quick_test_status.py
```

**Expected output:**
```
✅ mailbox        : running
✅ mta            : running
✅ ldap           : running
❌ imapd          : stopped
...
Summary: X running, Y stopped, 0 unknown
✅ Status looks correct!
```

### Test unlockAccount Function

```bash
python3 test_unlock_account.py user@example.com
```

### Test with Examples

```bash
python3 examples_unlock_account.py
```

---

## 🔧 Troubleshooting

### Common Issues

#### Account reported as locked although it is active

`zimbraPasswordLocked: TRUE` does **not** lock the account. It only means the user
cannot change their own password (an administrator has to). Whether an account is
locked is decided by `zimbraAccountStatus` alone:

| zimbraAccountStatus | Meaning |
|---|---|
| `active` | Normal, can log in |
| `locked` | Locked by an administrator |
| `lockout` | Locked automatically after too many failed passwords; `zimbraPasswordLockoutLockedTime` holds the time |
| `maintenance` / `pending` / `closed` | Cannot log in |

Since v1.11.1 `getAccountInfo` returns a `login_state` block with this already worked
out (`can_login`, `locked_reason`, `auto_unlock_at`, `user_can_change_password`), so a
model no longer has to interpret the raw attributes.

#### 1. Authentication Failed

**Error:** `No authToken in response`

**Solution:**
- Verify `ZIMBRA_ADMIN_USER` and `ZIMBRA_ADMIN_PASS` are correct
- Ensure admin user has API access permissions
- Check if admin URL is correct (should include port 7071)

#### 2. SSL Certificate Error

**Error:** `SSLError: certificate verify failed`

**Solution:**
```bash
export ZIMBRA_VERIFY_SSL=false
```

**Note:** Only disable SSL verification in test environments.

#### 3. Empty Server Status

**Error:** `total_servers: 0` or empty services array

**Solution:**
- Run `getServerList()` first to verify servers are accessible
- Check if admin user has permissions to query service status
- Verify Zimbra version compatibility (8.x, 9.x, 10.x supported)

#### 4. Connection Timeout

**Error:** `Request timeout`

**Solution:**
- Increase timeout: `export ZIMBRA_REQUEST_TIMEOUT=60`
- Check network connectivity to Zimbra server
- Verify firewall rules allow access to port 7071

### Debug Mode

Enable debug logging:

```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

Or set environment variable:
```bash
export ZIMBRA_LOG_LEVEL=DEBUG
```

---

## 📜 Version History

### v1.18.0 (2026-12-07) - Current

**FEATURE — task tags; FIX — folder and tag names with emoji**

- New: `listTags`, `createTag` (name and color)
- `createTask`: `tags`; tags the account does not have yet are created (`tag_color` sets their color)
- `updateTask`: `tags` replaces the set, `add_tags` and `remove_tags` change it; other fields are kept
- `searchTasks`: `tags` filter with `tags_match` any/all; `searchTasks` and `getTask` return tags as a list of names (was an empty string)
- `createFolder`, `createTaskFolder` and tag names refuse emoji and other 4-byte characters with a clear message; Zimbra cannot store them in names and failed with `service.FAILURE`

### v1.17.1 (2026-12-07)

**FIX — updateTask `append_notes` layout**

- Progress lines are newest first with no blank line between them; the first one adds a `---` line above the original notes (none when the notes were empty)
- HTML notes: one `<p>` per progress line and `<hr>` for the separator, inside the existing outer `<div>`; each update no longer wraps the notes in another `<div>`
- Notes that already start with older progress lines get the new line on top; they are not reformatted

### v1.17.0 (2026-12-07)

**FEATURE — task write tools; FIX — searchTasks start/due dates**

- New: `createTask`, `updateTask`, `getTask`, `moveTask`, `deleteTask`, `listTaskFolders`, `createTaskFolder`
- `updateTask` is a partial update and keeps categories and X-properties set by other clients; `append_notes` adds a dated progress note at the top of the notes
- Every task write supports `dry_run`, reads the task back, and is audit-logged; `deleteTask` moves to Trash and is a dry run unless `dry_run=false`
- `searchTasks`: the date reported as "due" was the start date, and the due filters used it; now `start_date` and `due_date` are separate and the filters use the due date. New `priority` filter; `status` accepts several values, `open` and Chinese names

### v1.16.0 (2026-12-06)

**FEATURE — security response and admin tools; FIX — seven admin tools**

- Fixes:
  - `getActiveSessions` always returned 0. It now gives per-protocol counts, each session with
    created / last access, and per-account grouping.
  - `getGrants` without `target_name` failed with HTTP 500. It now lists every domain, COS or
    server, uses the global target for `global`, or one grantee's grants everywhere.
  - `getQueueList` always failed and `searchMailQueue` reported success with no matches: the
    queue request was malformed.
  - `getMailboxStats` showed the server name as `N/A`.
  - `getVersionInfo` showed `@@BUILD_PLATFORM@@` and only the mailbox service build. It now adds
    the installed release and patch packages (host agent); the build host is `build_host`.
  - `searchByAttribute` warns when a COS matches the filter: accounts that inherit the value from
    their COS are not in the results.
  - Admin SOAP faults return Zimbra's reason at once instead of three retries ending in `500`.
- New tools (17): `endSessions`, `lockAccount`, `setPasswordMustChange`, `searchLoginHistory`,
  `auditPrivilegedAccounts`, `getEffectiveAttr`, `searchAllMailboxes`, `removeMessages`,
  `getGlobalConfig`, `getServerConfig`, `getPatchLevel`, `getCertificateInfo`, `queueAction`,
  `getServerStats`, `getLicenseInfo`, `getBackupStatus`, `getTwoFactorStatus`.
- Write tools are dry runs unless `confirm=true`, refuse the account the server logs in with, and
  write every confirmed change to the audit log.
- Host data needs jt_zmmsgtrace 2.4.3+ with a private API key.

### v1.15.0 (2026-12-04)

**FEATURE — change and delete drafts; FIX — Zimbra error reasons were lost**

- `saveDraft`: new `draft_id` replaces an existing draft in place (same id). Only drafts in the
  Drafts folder are accepted. The reply/forward link and the attachments carry over unless given
  again (`attachments=[]` removes them); the original is quoted again.
- `deleteDraft` (new): moves drafts to Trash, never a permanent delete. Every id must be a draft
  in Drafts, otherwise nothing is deleted. Supports `dry_run`.
- `listDrafts` (new): drafts in Drafts, newest first, with ids, recipients and a snippet.
- Mailbox requests: a SOAP fault (HTTP 500) now returns Zimbra's reason, such as
  `no such message`, at once instead of three retries ending in `500 Server Error`.

### v1.14.1 (2026-12-04)

**FIX — `saveDraft` recipient parameters had no type in the schema**

- `to`, `cc` and `bcc` are declared as a string or a list of strings (`cc` / `bcc` may also be
  null). With no type, clients could emit a bare address that was not valid JSON, and the call
  failed before reaching the server. Behavior is unchanged.

### v1.14.0 (2026-11-23)

**FEATURE — HTML drafts and signatures; FIX — unknown arguments were ignored**

- `saveDraft`: new `body_html` builds an HTML draft (`multipart/alternative`; the text part is
  `body` or converted from the HTML). `body` is optional when `body_html` is given. Without
  `body_html` the draft is plain text as before.
- `saveDraft`: replies and forwards in HTML mode quote the original as HTML under a
  From / To / Sent / Subject header, in a blockquote for replies.
- `saveDraft`: new `include_signature` (default `false`) inserts the account's default
  signature, or the reply/forward signature for replies when one is set, between the new
  text and the quote. The result reports `format` (`text` / `html`) and `signature`.
- All tools: arguments a tool does not declare are refused with the list of valid ones.
  `createAppointment` used to drop `description=` silently and create an empty appointment.
- `createAppointment` / `updateAppointment`: `description` is accepted as an alias of `notes`.

### v1.13.0 (2026-11-11)

**FEATURE — createFolder, moveMail**

- `createFolder`: create a mail folder under a parent given by exact path or folder id (no
  fuzzy match). Names with Chinese, spaces and brackets work. If the folder already exists it
  is returned with `created=false`. Returns `id`, `path`, `created`, `parent_subfolder_count`.
- `moveMail`: move one or more messages (ids as `searchMail` returns them) to a folder by exact
  path or id; `create_if_missing` creates the last level; `dry_run`; every message is read back
  and reported with its old and new folder. Trash and Junk are refused.
- Both warn when the parent folder has `ZIMBRA_FOLDER_DISPLAY_LIMIT` (default 100) subfolders
  or more, the point where Zimbra webmail hides the rest behind "Show remaining folders".
- `listFolders`: each folder now has `subfolder_count` (direct children).
- No delete tools were added.

### v1.12.1 (2026-10-17)

**FIX — searchMail results, attachment picking**

- `searchMail`: `to` / `cc` were always empty; results now include recipients.
- `searchMail`: `total` used to echo the page size. Zimbra does not report a match count, so `total` is `null` while `has_more` is true and exact on the last page.
- `searchMail`: `sender` / `recipient` / `cc` given as a domain (`example.com`) also find subdomain addresses such as `user@mail.example.com`. Each result carries `is_single_message` (Zimbra gives a lone message a negative conversation id).
- `getAttachmentText` / `getMailAttachment`: a `filename_pattern` without wildcards matches as plain text (`.pdf`, `S00123`). `getAttachmentText` without `part_id` uses the only attachment, or lists the part IDs when there are several.

### v1.12.0 (2026-10-09)

**FEATURE — attachments, text extraction, search, reading, calendar edits**

- Attachments: one-time download links on HTTP transports (files saved on the server
  ended up in the service's private /tmp, out of the client's reach), base64, rename,
  pick by file-name pattern. `getAttachmentText` reads PDF text or OCRs scans.
- `searchMail`: `include_subfolders`, `attachment_name`, `since`, `include_attachment_names`,
  `folder_path` and `snippet` per result; one-word subjects match inside longer tokens
  (`AB12345` did not find `採購單-AB12345-02`).
- `getMailDetail` reads the HTML body: HTML-only mail used to come back with an empty body.
  New `body_text`, `body_latest` (quoted history removed), `include_html`; `message_id` is
  accepted for `msg_id`. New `getMailDetails` (batch) and `waitForMail`.
- `getConversation` reports who wrote last (`reply_state`).
- `updateAppointment`, `deleteAppointment`, with the calendar guard above.
- `saveDraft` attachments. Fix: replies quoted an empty original because the quote was
  built from a field `getMailDetail` did not return.
- Tool results are plain JSON text, not `{"result": "<json string>"}`.

### v1.11.1 (2026-10-06)

**FIX — active accounts reported as locked**

A model reading `getAccountInfo` saw `zimbraPasswordLocked: TRUE` and concluded the
account was locked, although `zimbraAccountStatus` was `active`. That attribute only
stops the user from changing their own password. `getAccountInfo` now returns
`login_state`, derived from `zimbraAccountStatus` only: `can_login`, `meaning`,
`locked_reason` (administrator lock vs. failed-password lockout), `locked_since` and
`auto_unlock_at` for lockouts, `user_can_change_password`,
`must_change_password_at_next_login`, and a note on how to read the attributes.

### v1.11.0 (2026-10-02)

**FEATURE — createAppointment; FIX — searchMail `query` dropped the other filters**

- `createAppointment`: personal appointment with subject, start/end, location, notes,
  calendar (fuzzy name, must match one), all-day and reminder. No attendees, so nothing
  is sent to anyone. Duplicate guard on subject + start in the same calendar. Gated by
  `ZIMBRA_ENABLE_MAIL_READ` like the other calendar tools.
- `searchMail`: passing `query` used to replace every other filter, so `query` plus
  `sender` / `date_from` / `folder` silently searched without them and the results looked
  unfiltered. `query` is now ANDed with the other filters.

### v1.10.1 (2026-09-29)

**FIX — SSE clients stuck on an uninitialized session**

Every tool call, even `health_check`, returned `-32602 Invalid request parameters`, and
the server log said `Received request before initialization was complete`. The client's
SSE connection had dropped while the laptop slept; its EventSource reconnected on wake
and received a new `session_id`, but never re-sent `initialize`.

- `--transport sse` now also serves Streamable HTTP at `/mcp` on the same port. Existing
  `/sse` clients keep working; clients that support Streamable HTTP should switch to `/mcp`.
- Streamable HTTP runs stateless (`stateless_http=True`): there is no server-side session
  to lose, so sleep/wake and server restarts no longer break the client.
- API key check rewritten as plain ASGI middleware with a constant-time comparison.
  The previous `BaseHTTPMiddleware` logged an `AssertionError` traceback every time an
  SSE connection closed.

### v1.10.0 (2026-09-04)

**FEATURE — Calendar and Tasks read access**

Appointments and tasks live outside the message store, so `searchMail` could never
reach them even though `listFolders` showed the folders. Three new tools close that gap:

- **`searchCalendar`** — appointments in a date range, across all calendars or one
  folder. Recurring events are expanded via `calExpandInstStart` / `calExpandInstEnd`,
  so each result reports the occurrences that actually fall inside the window.
  Optional `include_attendees` fetches the full attendee list, capped at 20 results
  because it costs one extra request per appointment.
- **`getAppointment`** — one appointment in full: description body, every attendee with
  their reply status, recurrence rule, attachments.
- **`searchTasks`** — Zimbra Tasks with folder, status and due-date filters.

Notes:

- `date_from` / `date_to` are sent as SOAP attributes, not merged into the query
  string, so they coexist with a caller-supplied `query`. This is deliberately
  different from `searchMail`, where passing `query` causes the date parameters to
  be ignored.
- Zimbra returns nothing for an appointment or task search with an empty query — it
  does not mean "all items". "All calendars" is therefore expanded into an explicit
  `inid:` list built from the account's folders.
- Task status and due-date filtering happen client-side; Zimbra's task search has no
  reliable server-side operator for either, and task folders are small enough that
  fetching then filtering stays cheap.
- Attendee reply status comes from `<replies>` when present, falling back to
  `<at ptst>`. Both tools share that logic so the same meeting never reports two
  different answers.
- Parameter naming follows `getMailDetail`'s `msg_id` style: `appt_id`.

### v1.9.3 (2026-08-31)
**FIX**: `searchMail` date filters silently returned zero results
- `date_from` / `date_to` only parsed `YYYY/MM/DD`; any other form (notably ISO
  `2026-01-01`) fell through to Zimbra verbatim, producing a query that matched
  nothing — with **no error raised**, so it looked like "no such mail exists"
- New `_parse_search_date()` accepts `YYYY-MM-DD`, `YYYY/MM/DD`, `MM/DD/YYYY`, `YYYYMMDD`
- An unparseable date now returns an explicit error instead of an empty result set
- Note: `sender` / `from:` match the **email address only**, not a display name —
  搜尋中文人名或公司名請用 `query` 做全文搜尋

### v1.9.2 (2026-03-02)
**OPTIMIZATION**: Weak LLM compatibility
- **NEW HELPER**: `tool_response()` — compact JSON output with `usage_hint` injection
- All `json.dumps` calls migrated to `tool_response()` (removes `indent=2`, saves ~30% tokens)
- `USAGE_HINTS` dict: per-tool one-line guidance for weaker models (50+ tools)
- `getServerStatus`: NEW PARAM `summary` (default: true) — compact output, problem services only
- `getConversation`: NEW PARAM `limit` (default: 25) — truncates long threads, keeps newest
- `health_check`: replaced full services array with `stopped_service_names` list

### v1.9.1 (2026-02-26)
**FIX**: SSE/streamable-http transport fixes
- Disable DNS rebinding protection (fixes 421 Misdirected Request from external clients)
- Use uvicorn directly for host/port binding (FastMCP.run() limitation)
- Add API key authentication for SSE/HTTP transports (`--api-key` / `MCP_API_KEY`)

### v1.9.0 (2026-02-26)
**ENHANCEMENT**: `searchByAttribute` extra_attrs parameter
- New param `extra_attrs`: comma-separated attribute names to include beyond default fields
- Saves tokens — only returns requested extra attributes (e.g. `zimbraNotes,description`)

### v1.8.9 (2026-02-13)
**BUG FIX**: Accurate account counting via pagination
- `getAccountCount`: fixed undefined variable crash + wrong counts (Zimbra doesn't return `searchTotal`; now uses paginated element counting)
- `countAccountByCOS`: same fix — paginated counting instead of `limit=1` (was returning 0 for all COS)

### v1.8.8 (2026-02-13)
**OPTIMIZATION**: Server-side filtering audit
- `countAccountByCOS`: rewritten to use LDAP per-COS query (was fetching ALL accounts — 5-50MB waste)
- `getAllAccounts`: `status_filter` now server-side LDAP query (was client-side, pagination was inaccurate)

### v1.8.7 (2026-02-13)
**ENHANCEMENT**: `getAccountCount` server-side filtering
- Rewritten to use `SearchDirectoryRequest` with LDAP filter (was client-side iteration)
- **NEW PARAM**: `query` — arbitrary LDAP filter (e.g. `(zimbraMailHost=mail1.example.com)`)
- `status_filter` + `query` auto-combined with AND
- Returns only count, drastically reduces token usage

### v1.8.6 (2026-02-13)
**FEATURE**: Added SSE transport support
- `--transport` now accepts `stdio`, `sse`, `streamable-http`
- SSE transport for legacy MCP clients, backed by mcp SDK 1.22.0 native `run_sse_async()`

### v1.8.5 (2026-02-13)
**FEATURE**: Mail read tools gated by `ZIMBRA_ENABLE_MAIL_READ` toggle
- `searchMail`, `getMailDetail`, `getConversation`, `listFolders`, `getMailAttachment` only registered when `ZIMBRA_ENABLE_MAIL_READ=true` (default: `false`)
- Allows deployment without mail reading capability for security-sensitive environments
- Tool counts: admin 44+8 / user 13+8 (base + mail_read)

### v1.8.4 (2026-02-13)
**ROBUSTNESS**: Input validation guards for weaker LLM compatibility
- All `msg_id`/`conversation_id` params validated before SOAP calls — empty values return clear error with usage example
- `searchMail` response includes `usage_hint` field guiding how to use result IDs
- Docstring ID examples updated to realistic format (was `"12345"`, now `"894727"`)
- Prevents weaker models (e.g. gpt-oss:120b) from sending empty params

### v1.8.3 (2026-02-12)
**ENHANCEMENT**: saveDraft auto-quotes original message on reply/forward
- Reply drafts auto-append "On {date}, {from} wrote:" + `> ` quoted original body
- Forward drafts auto-append "Forwarded message" header + original body
- LLM only needs to provide reply text; original quoting is handled automatically
- Response includes `note` field telling LLM that quoting was already done

### v1.8.2 (2026-02-12)
**FIX**: JSON output CJK characters as readable text
- **FIX**: Global `ensure_ascii=False` — CJK characters output as readable text instead of `\uXXXX` escapes
- Prevents LLM misreading similar-looking Chinese characters (e.g. 諾→誠, 殷→般)

### v1.8.1 (2026-02-12)
**BUG FIX**: searchMail date range was exclusive (off-by-one)
- **FIX**: `date_from`/`date_to` now truly inclusive — Zimbra `after:`/`before:` boundaries auto-adjusted
- Querying "today's mail" now returns correct results

### v1.8.0 (2026-02-11)
**DUAL AUTHENTICATION MODE**: Admin + User mode support
- **NEW**: User mode authentication via `urn:zimbraAccount` (regular user credentials)
- **NEW CONFIG**: `ZIMBRA_USER_EMAIL`, `ZIMBRA_USER_PASS` for user mode
- **NEW**: Conditional tool registration — admin-only tools hidden in user mode
- **NEW**: User mode provides up to 18 tools for personal mailbox access
- **UNCHANGED**: Admin mode retains up to 49 tools with zero code path changes
- User mode tools: searchMail, getMailDetail, getConversation, getMailAttachment, listFolders, saveDraft, searchContacts, searchGal, health_check, clear_cache, cache_stats, getVersionInfo, + 6 jt_zmmsgtrace tools

### v1.7.0 (2026-02-11)
**MAIL, CONTACTS, DRAFTS & FOLDERS**: Full mailbox search, contacts, draft composition, folder management
- **NEW CATEGORY**: Mail & Contacts (7 tools)
  - `searchMail()` - Search mailbox by subject/sender/recipient/body/date (fuzzy folder match)
  - `getMailDetail()` - Get full message with body, headers, attachments
  - `getConversation()` - Get all messages in a conversation thread
  - `getMailAttachment()` - Download attachment to local file via REST
  - `listFolders()` - List mailbox folders with optional keyword filter
  - `saveDraft()` - Save new email or reply/forward as draft for review
  - `searchContacts()` - Search user's personal address book / contacts
- **NEW HELPER**: `query_zimbra_mail_api()` - Admin-delegated mail namespace SOAP requests
- **NEW CONFIG**: `ZIMBRA_MAIL_URL` - Web client URL for REST operations (attachment download)
- Total tools: 49

### v1.6.0 (2026-02-09)
**BULK AUDIT TOOLS**: LDAP-based single-call audit queries
- **NEW CATEGORY**: Bulk Audit (5 tools)
  - `getAllDelegations()` - List all sendAs/sendOnBehalfOf rights
  - `getAllForwardings()` - List all mail forwarding rules
  - `getAllOutOfOffice()` - List all auto-reply enabled accounts
  - `getInactiveAccounts()` - List accounts inactive for N+ days
  - `searchByAttribute()` - Generic LDAP filter search
- **FIX**: `getGrants()` without target_name no longer sends invalid `<target>` element
- Total tools: 42

### v1.5.0 (2026-02-09)
**COMPATIBILITY & TRANSPORT**: gpt-oss:120b compatibility + Streamable HTTP support
- **NEW**: Streamable HTTP transport mode (`--transport streamable-http`)
- **REMOVED**: `getTopMailboxesBySize()` (deprecated, use `getQuotaUsage()`)
- **FIX**: `getAccountQuota()` now uses UUID for GetMailboxRequest (was 500 error)
- **FIX**: `unlockAccount()` handles both "locked" and "lockout" states with fresh query
- **FIX**: `getQueueList()`/`searchMailQueue()` sender field uses full address (was domain-only)
- **FIX**: `searchMailQueue()` searches all 5 queues when queue_name not specified
- **FIX**: `getGrants()` default target_type changed to "account"
- **RENAME**: `max_results` → `limit` in 5 tools for consistent parameter naming
- **REWRITE**: All 37 tool docstrings with proper `Args: param_name:` format for LLM compatibility
- Total tools: 37

### v1.4.0 (2025-11-28)
**MAJOR RELEASE**: Added 12 new advanced query and monitoring tools
- **NEW CATEGORY**: Rights & Permissions (3 tools)
  - `getGrants()` - Query rights/permissions granted to or by an entity
  - `checkRight()` - Check if a grantee has a specific right on a target
  - `getDelegates()` - Query delegate settings for an account
- **NEW CATEGORY**: Directory & Search (1 tool)
  - `searchGal()` - Search Global Address List via SearchDirectory API
- **NEW CATEGORY**: COS Statistics (1 tool)
  - `countAccountByCOS()` - Count accounts by COS with statistics
- **NEW CATEGORY**: Advanced DL (1 tool)
  - `getDLMembership()` - Query which DLs an account/DL belongs to (nested relations)
- **NEW CATEGORY**: System Information (1 tool)
  - `getVersionInfo()` - Query Zimbra version information
- **BUG FIXES**:
  - Fixed `searchGal()` to use SearchDirectory API (more reliable)
  - Fixed `getGrants()` parsing to support multiple XML formats and attribute names
  - Added pagination info to `searchGal()`
- **REMOVED**: `getAllLocales()`, `getAllTimezones()`, `searchAutoProvDirectory()`, `getLicenseInfo()`, `verifyCertKey()`, `getCert()`, `getCSR()` (not commonly needed or Network Edition only)
- **Total tools increased from 31 to 38** (23% increase!)
- Perfect for: Security audits, permission management, GAL searches, system inventory

### v1.3.1 (2025-11-28)
**ENHANCEMENT**: Added pagination support to getCOSInfo()
- **NEW PARAMETERS**: `limit` and `offset` for attribute pagination
- Prevents context overflow when querying all COS attributes
- Example: `getCOSInfo("default", attr_filter=".*", limit=50)` returns first 50 attributes
- Returns `matched_attributes` (after filtering) and `returned_attributes` (after pagination)
- Adds `display_message` showing pagination status (e.g., "顯示前 50 筆（共 498 筆，還有 448 筆未顯示）")
- Attributes are sorted alphabetically for consistent pagination
- Perfect for browsing large attribute sets without overwhelming context

### v1.3.0 (2025-11-27)
**NEW FEATURE**: Added getActiveSessions() for real-time session monitoring
- **NEW TOOL**: `getActiveSessions()` - Query currently logged-in users
- Shows SOAP (web client), IMAP, POP3, and admin sessions
- **Fast mode**: Get session counts only (summary)
- **Detailed mode**: List all active users with session details
- Real-time data (no caching) for accurate monitoring
- Perfect for: "誰現在正在登入？", "有多少人正在使用？"
- Total tools increased from 31 to 32

### v1.2.6 (2025-11-27)
**UX IMPROVEMENT**: Added display_message to all pagination functions
- **NEW**: `create_pagination_message()` helper function
- All pagination functions now show clear messages like:
  - "顯示 10 筆（共 10 筆，已全部顯示）"
  - "顯示前 100 筆（共 250 筆，還有 150 筆未顯示）"
- **Updated functions**: getAllAccounts, getAllDistributionLists, getDLMembers, getQuotaUsage
- **Bonus fix**: getAllDistributionLists had same 'more' bug - now fixed!
- Users no longer confused about whether they're seeing all results

### v1.2.5 (2025-11-27)
**BUG FIX**: Fixed getAccountCount() returning incorrect count (CRITICAL)
- **Bug**: `getAccountCount()` showed 1 account when actually 10 exist
- **Root cause**: `getAllAccounts()` was using 'more' (boolean) as count!
- **Fixed**: getAllAccounts now correctly parses searchTotal attribute
- **Enhanced**: getAccountCount now uses full iteration fallback for accuracy

### v1.2.4 (2025-11-27)
**SAFETY**: Enhanced getCOSInfo() with safe-by-default behavior
- **Without filter**: Returns only ~30 common attributes (prevents context overflow)
- **With filter**: Returns filtered attributes (targeted queries)
- Use `attr_filter=".*"` to get all attributes (with warning)
- Response includes helpful suggestions for common filter patterns
- Safe by default - no more accidental context overflow!

### v1.2.3 (2025-11-27)
**NEW TOOL**: Added getCOSInfo() with attribute filtering
- Query specific COS by name with regex attribute filtering
- Solves context overflow issue when querying COS settings
- Use `attr_filter="password"` to get only password-related settings
- Examples: `getCOSInfo("default", attr_filter="password|quota|limit")`
- Total tools increased from 30 to 31

### v1.2.2 (2025-11-27)
**PERFORMANCE**: Added getQuotaUsage() for fast account storage ranking
- **NEW TOOL**: `getQuotaUsage()` - Single API call, up to 1000x faster!
- Uses Zimbra's `GetQuotaUsageRequest` API (optimized for bulk queries)
- Supports sorting by totalUsed, percentUsed, quotaLimit
- Supports pagination (limit, offset) for large systems
- `getTopMailboxesBySize()` now uses `getQuotaUsage()` internally (backward compatible)
- Total tools increased from 29 to 30

### v1.2.1 (2025-11-27)
**BUG FIX**: Fixed dynamic distribution list support
- `getAllDistributionLists()` now queries both static DLs and dynamic groups
- Fixed query to include `types="distributionlists,dynamicgroups"`
- Added `memberURL` attribute detection for accurate dynamic group identification
- Applied fix to `getDLInfo()` and `getDLMembers()` as well

### v1.2.0 (2025-11-27)
**NEW FEATURE**: Added jt_zmmsgtrace integration
- 6 new tools for mail tracing via jt_zmmsgtrace API
- Search by sender, recipient, message ID, host, time
- Comprehensive mail delivery path tracking
- Support for regex patterns in searches
- Total tools increased from 23 to 29

### v1.1.7 (2025-11-27)
**BUG FIX**: Fixed getAllDistributionLists() memberCount issue
- Added `include_member_count` parameter (default: False)
- When False (default): Returns null for memberCount (fast)
- When True: Queries actual member count per DL (slower but accurate)
- Fixed incorrect Zimbra attribute usage that always returned 0

### v1.1.6 (2025-11-27)
**NEW FEATURE**: Added getAllDistributionLists() function
- List all distribution lists in the system
- Domain filtering support (single or multiple domains)
- Pagination support with offset and limit
- Returns DL details: name, displayName, dynamic, description, memberCount
- Total tools increased from 22 to 23

### v1.1.5 (2025-11-27)
**MAJOR FIX**: Completely rewrote service status parsing
- Fixed incorrect XML parsing (was looking for wrong element structure)
- Discovered actual Zimbra format: `<status service="X">1</status>`
- Confirmed status codes: "1"=running, "0"=stopped
- Added timestamp conversion to ISO format
- Services now show correct running/stopped status

### v1.1.3 (2025-11-27)
**Enhanced unlockAccount with safety checks**
- Only unlocks accounts in 'locked' status
- Returns 'skipped' status for non-locked accounts
- Prevents accidental status modification

### v1.1.1 (2025-11-27)
**Fixed getServerStatus with improved XML parsing**
- Added multiple SOAP request format fallback strategies
- Enhanced XML parsing with 3 different parsing strategies
- Improved compatibility with Zimbra 10.x FOSS edition

### v1.1.0 (2025-01-27)
- Added account unlock functionality
- Added mail queue search capabilities
- Added mailbox statistics and storage rankings
- Enhanced queue monitoring features

### v1.0.0 (2025-01-27)
Initial release with basic functionality

---

## 🤝 Contributing

### Reporting Issues

If you encounter any issues:

1. Check the [Troubleshooting](#troubleshooting) section
2. Enable debug logging and capture the output
3. Include your Zimbra version (`zmprov -v`)
4. Create an issue with detailed information

### Development

To contribute:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

---

## 📄 License

MIT License

Copyright (c) 2025 Jason Cheng

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---

## 📚 Additional Resources

### Documentation Files

- `FIX_v1.1.5_SUMMARY.md` - Detailed v1.1.5 fix summary
- `QUICK_TEST_v1.1.5.md` - Quick testing guide
- `UNLOCK_ACCOUNT_FIX.md` - unlockAccount feature documentation
- `TESTING_GUIDE.md` - Comprehensive testing guide

### Test Scripts

- `quick_test_status.py` - Quick service status test
- `test_unlock_account.py` - unlockAccount function test
- `examples_unlock_account.py` - Usage examples

### Related Links

- [Zimbra SOAP API Documentation](https://wiki.zimbra.com/wiki/SOAP_API_Reference_Material)
- [FastMCP Documentation](https://github.com/jlowin/fastmcp)
- [Claude Desktop MCP Configuration](https://docs.claude.com/en/docs/claude-code/mcp)

---

## 📞 Support

For questions or support:

- Review the documentation in this repository
- Check the troubleshooting section
- Create an issue with detailed information

---

**Happy Monitoring!** 🚀

_This MCP server makes Zimbra administration easier through natural language interactions with Claude._
