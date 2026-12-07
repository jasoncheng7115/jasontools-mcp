#!/usr/bin/env python3
"""
MCP server for Zimbra Collaboration Suite - v1.18.0
===============================================================================
Author: Jason Cheng (co-created with Claude Code)
License: MIT
Repository: https://github.com/jasoncheng7115/jasontools-mcp
Created: 2025-01-27
Updated: 2026-12-07

Reference:
This implementation follows design patterns from mcp_wazuh_sample.py
architecture by Jason Cheng.

FastMCP-based Zimbra integration providing comprehensive email system monitoring
and analysis capabilities through natural language interactions.

Version History:
- v1.18.0 (2026-12-07): FEATURE - task tags; FIX - folder and tag names with emoji
                       - NEW: listTags, createTag (name, color)
                       - createTask: tags (missing tags are created, tag_color sets their color)
                       - updateTask: tags (replace the set), add_tags, remove_tags
                       - searchTasks: tags filter (tags_match any/all); searchTasks and getTask
                         return tags as a list of names (was an empty string)
                       - createFolder, createTaskFolder and tag names refuse characters outside
                         the BMP (most emoji): Zimbra fails with service.FAILURE on them
- v1.17.1 (2026-12-07): FIX - updateTask append_notes layout
                       - progress lines are newest first with no blank line between them;
                         a "---" line (HTML: <hr>) separates them from the original notes
                       - HTML: one <p> per progress line inside the existing outer <div>;
                         each update no longer wraps the notes in another <div>
- v1.17.0 (2026-12-07): FEATURE - task write tools; FIX - searchTasks start/due dates
                       - NEW: createTask, updateTask (partial update, append_notes progress
                         log, add/remove attachments), getTask, moveTask, deleteTask (to Trash,
                         dry run by default), listTaskFolders, createTaskFolder
                       - updateTask keeps fields it is not given, including X-props and
                         categories written by other clients; recurring or assigned tasks
                         are refused
                       - every task write supports dry_run, reads back, and is audit-logged
                       - searchTasks: "due" was the START date; now start_date and due_date
                         are separate and the due filters use the real due date; new
                         priority filter; status accepts several values, "open" and
                         Chinese names; returns location, tags, has_reminder
- v1.16.0 (2026-12-06): FEATURE - security response and admin tools; FIX - five admin tools
  - FIX getActiveSessions: always returned 0 (parsed element names that DumpSessionsResponse does
    not use). Now per protocol counts, session list with created/last access, group by account.
  - FIX getGrants: without target_name it failed with HTTP 500. Now lists every domain/cos/server,
    uses the global target for "global", or one grantee's grants everywhere.
  - FIX getMailboxStats: server name was "N/A".
  - FIX getVersionInfo: drops "@@BUILD_PLATFORM@@"; the build host is build_host; adds the
    installed release (zmcontrol -v) and patch packages from the host agent.
  - FIX searchByAttribute: warns when a COS matches the filter, because accounts that inherit a
    value from their COS are not returned (use getEffectiveAttr).
  - FIX getQueueList / searchMailQueue: the queue request was malformed, so getQueueList always
    failed and searchMailQueue reported success with no matches. Recipients come from the
    queue item's "to" attribute.
  - Admin SOAP faults return Zimbra's reason at once instead of three retries ending in "500".
  - NEW searchAllMailboxes / removeMessages: find the same message in every mailbox by
    Message-ID, sender, subject or query; remove = move to Trash (default) or delete for good.
    Dry run unless confirm=true; expected_count aborts if the matches changed.
  - NEW endSessions (invalidate all auth tokens), lockAccount, setPasswordMustChange: dry run
    unless confirm=true; the account the server logs in with is refused.
  - NEW searchLoginHistory: logins, failures, lockouts, client IP, protocol, user agent from
    audit.log, with statistics by account/IP; directory lockout data as fallback.
  - NEW auditPrivilegedAccounts: admin accounts and groups, adminLoginAs / loginAs grants,
    admins without recent logins.
  - NEW getEffectiveAttr (value in effect and where it comes from), getGlobalConfig and
    getServerConfig (regex filter required, secrets redacted).
  - NEW getPatchLevel, getCertificateInfo (expiry, SAN, same cert on all services),
    queueAction (hold/release/requeue/delete, dry run), getServerStats (heap, connections,
    host load/memory/disk).
  - NEW Network Edition: getLicenseInfo, getBackupStatus, getTwoFactorStatus.
  - Host data (audit.log, packages, disk) comes from jt_zmmsgtrace 2.4.3+ (/api/audit,
    /api/hostinfo), which refuses those endpoints while its API key is the placeholder.
  - All confirmed changes are written to the audit log.
- v1.15.0 (2026-12-04): FEATURE - change and delete drafts; FIX - Zimbra error reasons were lost
  - saveDraft: draft_id replaces an existing draft in place (same id). Only drafts in the
    Drafts folder are accepted. The reply/forward link and the attachments carry over unless
    given again (attachments=[] removes them); the original is quoted again.
  - deleteDraft: moves drafts to Trash (no permanent delete). Every id must be a draft in
    Drafts, otherwise nothing is deleted. dry_run supported.
  - listDrafts: drafts in Drafts, newest first, with ids, recipients and a snippet.
  - Mailbox requests: a SOAP fault (HTTP 500) now returns Zimbra's reason (e.g. "no such
    message") at once instead of three retries ending in "500 Server Error".
- v1.14.1 (2026-12-04): FIX - saveDraft recipient parameters had no type in the schema
  - to / cc / bcc are declared as a string or a list of strings (cc / bcc also null).
    The untyped schema let clients emit a bare address that was not valid JSON, so the
    call failed before reaching the server.
- v1.14.0 (2026-11-23): FEATURE - HTML drafts and signatures; FIX - unknown arguments were ignored
  - saveDraft: body_html builds an HTML draft (multipart/alternative; text/plain from `body`
    or converted from the HTML). Replies/forwards quote the original as HTML under a
    From/To/Sent/Subject header (blockquote), like Zimbra web. Without body_html the
    draft is plain text as before; `body` is optional when body_html is given.
  - saveDraft: include_signature (default false) inserts the account's default signature
    (reply/forward signature for replies when set) between the new text and the quote.
  - Tools refuse arguments they do not declare and list the valid ones (createAppointment
    silently dropped description=, leaving the appointment empty).
  - createAppointment / updateAppointment: description is accepted as an alias of notes.
- v1.13.0 (2026-11-11): FEATURE - createFolder, moveMail; listFolders subfolder_count
  - createFolder: parent by exact path or folder id (no fuzzy match); returns the existing
    folder (created=false) when the name is already there.
  - moveMail: move one or more messages to a folder by exact path or id; optional
    create_if_missing; dry_run; result read back from Zimbra. Trash/Junk are refused.
  - Warns when the parent folder reaches ZIMBRA_FOLDER_DISPLAY_LIMIT subfolders (default 100,
    where Zimbra webmail starts hiding folders behind "Show remaining folders").
  - No delete tools: folders and mail can only be created and moved.
- v1.12.1 (2026-10-17): FIX - searchMail recipients/total/domain senders, attachment picking
  - searchMail: "to"/"cc" were always empty (SearchRequest now asks for recipients, recip=2).
  - searchMail: "total" echoed the page size; Zimbra gives no match count, so total is now
    null while has_more is true and exact on the last page.
  - searchMail: sender/recipient/cc given as a domain ("example.com") also finds subdomain
    addresses such as user@mail.example.com; each result has is_single_message.
  - getAttachmentText / getMailAttachment: filename_pattern without wildcards is a plain
    substring (".pdf" works). getAttachmentText with no part_id uses the only attachment, or
    lists part_ids when there are several.
- v1.12.0 (2026-10-09): FEATURE - attachments, text extraction, search, reading, calendar edits
  - getMailAttachment: one-time download link over HTTP (/dl/<token>, 10 min), base64
    (<=10 MB) or saved file; filename override; filename_pattern picks attachments
    without a part_id. Files saved on the server landed in the unit's PrivateTmp,
    which clients could not reach.
  - getAttachmentText: PDF text layer (pdftotext), OCR chi_tra+eng (tesseract) when a
    PDF is a scan, OCR for images, text files.
  - searchMail: include_subfolders (under:), attachment_name (filename:), since
    (to the second), include_attachment_names, folder_path + snippet per message;
    a one-word subject also matches inside longer tokens (subject:*X*).
  - getMailDetail: reads the HTML body (html=1); body_text is plain text converted from
    HTML when there is no text part (HTML-only mail used to return an empty body),
    body_latest drops quoted history, include_html; "message_id" accepted for msg_id.
  - getMailDetails (batch, <=50), waitForMail (async poll until a matching mail arrives).
  - getConversation: reply_state (last_from_self / last_from_other / awaiting_my_reply,
    aliases count as self), body_latest per message.
  - updateAppointment / deleteAppointment (confirm); calendars other than 'Calendar'
    need allow_other_calendar=true; appointments with attendees are refused.
  - saveDraft: attachments (base64 or another message's part), list recipients.
    FIX: reply quoting read getMailDetail's missing "body_text" field and quoted nothing.
  - Tools return plain JSON text (structured_output off): clients no longer receive
    {"result": "<json string>"} that had to be decoded twice.
  - Write audit log (ZIMBRA_AUDIT_LOG, default ~/.local/state/mcp_zimbra/audit.jsonl).
- v1.11.1 (2026-10-06): FIX - models reported active accounts as locked
  - zimbraPasswordLocked=TRUE (user may not change their own password) was read as an
    account lock; a user's model concluded "帳號目前已被鎖定" for an active account
  - getAccountInfo now returns `login_state` derived only from zimbraAccountStatus:
    can_login, meaning, locked_reason (admin lock vs failed-password lockout),
    locked_since / auto_unlock_at for lockouts, user_can_change_password,
    must_change_password_at_next_login, and a note on how to read the attributes
  - Tool description tells the model to judge locks from login_state only
- v1.11.0 (2026-10-02): FEATURE - createAppointment; FIX - searchMail query ignored other filters
  - createAppointment: personal appointment (subject, start/end, location, notes, calendar,
    all-day, reminder). No attendees, so no invitations go out. A retried call does not
    create a second copy: same subject + start in the same calendar returns the existing one.
    Result is read back with getAppointment. Registered with the mail read tools
    (ZIMBRA_ENABLE_MAIL_READ), since it uses the same delegated mailbox access.
  - searchMail: `query` used to replace every other filter, so query + sender/date/folder
    silently dropped the sender/date/folder and looked unfiltered. They are now ANDed.
- v1.10.1 (2026-09-29): FIX - SSE clients stuck on an uninitialized session
  - Symptom: every tool call (even health_check) returned -32602 "Invalid request
    parameters"; server log said "Received request before initialization was complete"
  - Cause: the client's SSE connection dropped (laptop sleep), its EventSource
    auto-reconnected and got a new session_id, but never re-sent `initialize`
  - `--transport sse` now also serves Streamable HTTP at /mcp on the same port;
    existing /sse clients keep working, clients should move to /mcp
  - Streamable HTTP runs stateless (stateless_http=True): no server-side session to
    lose, so a sleep/wake or server restart no longer breaks the client
  - API key check rewritten as plain ASGI middleware (constant-time compare);
    BaseHTTPMiddleware raised an AssertionError in the log on every SSE disconnect
- v1.10.0 (2026-09-04): FEATURE - Calendar and Tasks read access
  - NEW TOOL searchCalendar: appointments in a date range, across all calendars or
    one folder; expands recurring events via calExpandInstStart/End; optional
    include_attendees (capped at 20 results, one extra fetch each)
  - NEW TOOL getAppointment: full detail for one appointment — description body,
    every attendee with reply status (<replies> overrides <at ptst>), recurrence
    rule, attachments
  - NEW TOOL searchTasks: Zimbra Tasks with folder / status / due-date filters;
    status and due filtering happen client-side because Zimbra task search has no
    reliable server-side operator for them
  - Unlike searchMail, date_from/date_to are SOAP attributes rather than query
    terms, so a caller-supplied `query` and the date range now apply together
    instead of the query silently winning
  - Param naming follows getMailDetail's msg_id style: appt_id
- v1.9.3 (2026-08-31): FIX - searchMail date_from/date_to silently returned 0 results
  - Only YYYY/MM/DD parsed; any other form (e.g. ISO 2026-01-01) was passed to
    Zimbra verbatim, producing a query that matched nothing with no error raised
  - Now accepts YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY, YYYYMMDD via _parse_search_date()
  - An unparseable date now returns an explicit error instead of an empty result set
- v1.9.2 (2026-03-02): OPTIMIZATION - Weak LLM compatibility
                       - NEW HELPER: tool_response() — compact JSON output with usage_hint injection
                       - All json.dumps calls migrated to tool_response() (removes indent=2, saves ~30% tokens)
                       - USAGE_HINTS dict: per-tool one-line guidance for weaker models (50+ tools)
                       - getServerStatus: NEW PARAM summary (default: true) — compact output, problem services only
                       - getConversation: NEW PARAM limit (default: 25) — truncates long threads, keeps newest
                       - health_check: replaced full services array with stopped_service_names list
- v1.9.1 (2026-02-26): FIX - SSE/streamable-http transport fixes
                       - Disable DNS rebinding protection (fixes 421 Misdirected Request)
                       - Use uvicorn directly for host/port binding (FastMCP.run() limitation)
                       - Add API key authentication for SSE/HTTP transports (--api-key / MCP_API_KEY)
- v1.9.0 (2026-02-26): ENHANCEMENT - searchByAttribute extra_attrs parameter
                       - New param `extra_attrs`: comma-separated attribute names to include
                         beyond default fields (saves tokens; only returns what you ask for)
- v1.8.9 (2026-02-13): BUG FIX - Accurate account counting via pagination
                       - getAccountCount: fixed undefined variable crash + wrong counts
                         (Zimbra doesn't return searchTotal; now uses paginated element counting)
                       - countAccountByCOS: same fix — paginated counting instead of limit=1
                         (was returning 0 for all COS due to missing searchTotal attribute)
- v1.8.8 (2026-02-13): OPTIMIZATION - Server-side filtering audit
                       - countAccountByCOS: rewritten to use LDAP per-COS query
                         (was fetching ALL accounts into Python to count — 5-50MB waste)
                       - getAllAccounts: status_filter now uses server-side LDAP query
                         (was client-side Python loop — pagination/total were inaccurate)
- v1.8.7 (2026-02-13): ENHANCEMENT - getAccountCount server-side filtering
                       - Rewritten to use SearchDirectoryRequest with LDAP filter (was client-side)
                       - NEW PARAM: query — arbitrary LDAP filter for advanced filtering
                       - status_filter + query auto-combined with AND
                       - Drastically reduces token usage (returns count only, not full account list)
- v1.8.6 (2026-02-13): FEATURE - Added SSE transport support
                       - --transport now accepts: stdio (default), sse, streamable-http
                       - SSE transport uses same --host/--port as streamable-http
                       - Backed by mcp SDK 1.22.0 native run_sse_async()
- v1.8.5 (2026-02-13): FEATURE - Mail read tools gated by ZIMBRA_ENABLE_MAIL_READ toggle
                       - searchMail, getMailDetail, getConversation, listFolders, getMailAttachment
                         only registered when ZIMBRA_ENABLE_MAIL_READ=true (default: false)
                       - NEW DECORATOR: mail_read_tool() — conditional tool registration
                       - Startup log shows DISABLED hint when mail read is off
                       - Tool counts: admin 44+5 / user 13+5 (base + mail_read)
- v1.8.4 (2026-02-13): ROBUSTNESS - Input validation guards for weaker LLM compatibility
                       - All msg_id/conversation_id params validated before SOAP calls
                       - Empty or missing IDs return clear error with correct usage example
                       - searchMail response includes usage_hint showing how to use result IDs
                       - Docstring ID examples updated to realistic format (was "12345")
                       - Prevents gpt-oss:120b empty-param errors via early guard returns
- v1.8.3 (2026-02-12): ENHANCEMENT - saveDraft auto-quotes original message on reply/forward
                       - Reply: appends "On {date}, {from} wrote:" + quoted original body
                       - Forward: appends "Forwarded message" header + original body
                       - LLM only provides reply text; quoting handled automatically
                       - Docstring clarified: body = your reply only, original is auto-appended
- v1.8.2 (2026-02-12): FIX - JSON output now uses ensure_ascii=False globally
                       - CJK characters output as readable text instead of \\uXXXX escapes
                       - Prevents LLM misreading similar-looking Chinese characters
                       - Affects all 115 json.dumps calls via global default override
- v1.8.1 (2026-02-12): BUG FIX - searchMail date range was exclusive (off-by-one)
                       - FIX: date_from/date_to now inclusive (after:-1day, before:+1day)
                       - Zimbra after:/before: are exclusive; adjusted boundaries automatically
                       - "today's mail" queries now return correct results
- v1.8.0 (2026-02-11): NEW FEATURE - Dual authentication mode (Admin + User)
                       - User mode: authenticate with regular account credentials
                       - User mode provides 18 tools for personal mailbox access
                       - Admin mode: unchanged, all 49 tools available
                       - NEW CONFIG: ZIMBRA_USER_EMAIL, ZIMBRA_USER_PASS for user mode
                       - Conditional tool registration via admin_only_tool() decorator
                       - Total tools: 49 (admin) / 18 (user)
- v1.7.0 (2026-02-11): NEW FEATURE - Mail search, contacts, drafts, folder management
                       - NEW TOOL: searchMail() - Search mailbox by subject/sender/recipient/body/date
                       - NEW TOOL: getMailDetail() - Get full message with body, headers, attachments
                       - NEW TOOL: getConversation() - Get all messages in a conversation thread
                       - NEW TOOL: getMailAttachment() - Download attachment to local file via REST
                       - NEW TOOL: listFolders() - List mailbox folders with fuzzy name matching
                       - NEW TOOL: saveDraft() - Save new email or reply/forward as draft
                       - NEW TOOL: searchContacts() - Search user's personal address book
                       - NEW HELPER: query_zimbra_mail_api() - Admin-delegated mail namespace SOAP
                       - NEW CONFIG: ZIMBRA_MAIL_URL - Web client URL for REST operations
                       - Total tools: 49
- v1.6.0 (2026-02-09): NEW FEATURE - Bulk audit tools (LDAP-based, single-call)
                       - NEW TOOL: getAllDelegations() - List all sendAs/sendOnBehalfOf rights
                       - NEW TOOL: getAllForwardings() - List all mail forwarding rules
                       - NEW TOOL: getAllOutOfOffice() - List all auto-reply enabled accounts
                       - NEW TOOL: getInactiveAccounts() - List accounts inactive for N+ days
                       - NEW TOOL: searchByAttribute() - Generic LDAP filter search
                       - FIX: getGrants without target_name no longer sends invalid <target> element
                       - Total tools: 42
- v1.5.0 (2026-02-09): COMPATIBILITY - gpt-oss:120b model compatibility improvements
                       - REMOVED: getTopMailboxesBySize (deprecated, use getQuotaUsage)
                       - FIX: getAccountQuota now uses UUID for GetMailboxRequest (was 500 error)
                       - FIX: unlockAccount handles both "locked" and "lockout" states with fresh query
                       - FIX: getQueueList/searchMailQueue sender field uses full address (was domain-only)
                       - FIX: searchMailQueue searches all 5 queues when queue_name not specified
                       - FIX: getGrants default target_type changed to "account"
                       - RENAME: max_results → limit in 5 tools for consistent naming
                       - REWRITE: All 37 tool docstrings with proper Args format for LLM compatibility
                       - Total tools: 37
- v1.3.0 (2025-11-27): NEW FEATURE - Added getActiveSessions() for real-time session monitoring
                       - NEW TOOL: getActiveSessions() - Query currently logged-in users
                       - Shows SOAP (web), IMAP, POP3, and admin sessions
                       - Supports detailed session list or summary counts
                       - Real-time data (no caching) for accurate session monitoring
                       - Total tools increased from 31 to 32
- v1.2.6 (2025-11-27): UX IMPROVEMENT - Added display_message to all pagination functions
                       - NEW: create_pagination_message() helper function
                       - getAllAccounts: Added display_message (e.g., "Showing first 100 items (250 total, 150 remaining)")
                       - getAllDistributionLists: Added display_message + fixed same 'more' bug
                       - getDLMembers: Added display_message
                       - getQuotaUsage: Added display_message
                       - Users now clearly see if viewing partial results!
- v1.2.5 (2025-11-27): BUG FIX - Fixed getAccountCount() returning incorrect count
                       - getAllAccounts: Fixed total_matches calculation (was using 'more' as count!)
                       - getAccountCount: Now uses accurate counting with full iteration fallback
                       - Added counting_method to show how count was determined
                       - Bug discovered: getAccountCount showed 1 when actually 10 accounts exist
- v1.2.4 (2025-11-27): SAFETY - Enhanced getCOSInfo() with safe-by-default behavior
                       - Without attr_filter: Returns only ~30 common attributes (SAFE)
                       - With attr_filter: Returns filtered attributes (TARGETED)
                       - Use attr_filter=".*" to get all attributes (with warning)
                       - Prevents context overflow when querying COS without filter
                       - Response includes suggestions for common filter patterns
- v1.2.3 (2025-11-27): NEW TOOL - Added getCOSInfo() with attribute filtering
                       - Query specific COS by name with regex attribute filtering
                       - Solves context overflow issue when querying COS settings
                       - Use attr_filter="password" to get only password-related settings
                       - Total tools increased from 30 to 31
- v1.2.2 (2025-11-27): PERFORMANCE - Added getQuotaUsage() for fast account storage ranking
                       - NEW TOOL: getQuotaUsage() - Single API call, up to 1000x faster!
                       - Uses Zimbra's GetQuotaUsageRequest API (optimized for bulk queries)
                       - Supports sorting by totalUsed, percentUsed, quotaLimit
                       - Supports pagination (limit, offset) for large systems
                       - getTopMailboxesBySize() now uses getQuotaUsage internally (backward compatible)
                       - Total tools increased from 29 to 30
- v1.2.1 (2025-11-27): Fixed dynamic distribution list support
                       - getAllDistributionLists now queries both static DLs and dynamic groups
                       - getDLInfo now handles dynamic groups correctly
                       - getDLMembers now handles dynamic groups correctly
                       - Added proper element type detection (<dl> vs <dynamicGroup>)
- v1.2.0 (2025-11-27): Added jt_zmmsgtrace integration
                       - 6 new tools for mail tracing via jt_zmmsgtrace API
                       - Search by sender, recipient, message ID, host, time
                       - Comprehensive mail delivery path tracking
                       - Support for regex patterns in searches
                       - Total tools increased from 23 to 29
- v1.1.7 (2025-11-27): Fixed getAllDistributionLists() memberCount issue
                       - Added include_member_count parameter (default: False)
                       - When True: Queries actual member count per DL (slower but accurate)
                       - When False: Returns null for memberCount (faster)
                       - Fixed incorrect attribute usage (was using wrong Zimbra attribute)
- v1.1.6 (2025-11-27): Added getAllDistributionLists() function
                       - List all distribution lists with domain filtering
                       - Pagination support (limit, offset)
                       - Returns DL details: name, displayName, dynamic, description, memberCount
                       - Total tools increased from 22 to 23
- v1.1.5 (2025-11-27): MAJOR FIX - Completely rewrote parse_server_status()
                       - Discovered actual Zimbra XML format: <status service="X">1</status>
                       - Fixed incorrect XML parsing (was looking for <service> elements)
                       - Now correctly parses flat <status> elements with service attribute
                       - Confirmed: "1"=running, "0"=stopped (not reversed!)
                       - Timestamp conversion to ISO format
                       - Services now show correct running/stopped status
- v1.1.4 (2025-11-27): Attempted status normalization (incomplete - wrong XML structure assumed)
- v1.1.3 (2025-11-27): Enhanced unlockAccount with status validation
                       - Now only unlocks accounts in 'locked' status
                       - Returns 'skipped' status for non-locked accounts
                       - Added comprehensive logging and safety checks
                       - Prevents accidental status modification
- v1.1.2 (2025-11-27): Fixed service status parsing - now checks attributes AND text
                       - Added extract_status() helper to check multiple locations
                       - Status now correctly parsed from text, attributes, or child elements
                       - Enhanced debug logging with 1500 chars of XML response
- v1.1.1 (2025-11-27): Fixed getServerStatus function with improved XML parsing
                       - Added multiple SOAP request format fallback strategies
                       - Enhanced XML parsing with 3 different parsing strategies
                       - Added detailed debug logging for troubleshooting
                       - Improved compatibility with Zimbra 10.x FOSS edition
- v1.1.0 (2025-01-27): Added account unlock, mail queue search, mailbox statistics,
                       storage usage rankings, and enhanced queue monitoring
- v1.0.0 (2025-01-27): Initial release with basic account, DL, server, and queue tools

Features (79 tools admin / 31 tools user, with mail read enabled):
- Account management: info, quota, aliases, unlock, listing, counting
- Distribution list: info, members, listing all DLs (static & dynamic)
- Mail queue monitoring: statistics, listing, searching
- Mail tracing (jt_zmmsgtrace): delivery path tracking, search by various criteria
- Quota usage analysis: FAST bulk quota queries with sorting
- Mailbox statistics and storage usage analysis
- System status and health checks
- Server inventory and service monitoring
- Active session monitoring: Real-time logged-in users tracking (NEW in v1.3.0)
- Domain and COS (Class of Service) information with attribute filtering
- Comprehensive caching and retry mechanisms
- Real-time queue analysis for bounce/delivery troubleshooting

Installation:
pip install mcp requests urllib3

Configuration Methods (Priority: CLI Args > Environment Variables > Defaults):

1. Command Line Arguments (Recommended):
   python3 mcp_zimbra.py \\
     --admin-url "https://mail.example.com:7071/service/admin/soap" \\
     --admin-user "admin@example.com" \\
     --admin-pass "password"

   Available arguments:
   --admin-url             Zimbra Admin SOAP API URL
   --admin-user            Zimbra admin username
   --admin-pass            Zimbra admin password
   --use-ssl               Enable SSL/TLS (true/false, default: true)
   --cache-duration        Cache duration in seconds (default: 300)
   --request-timeout       Request timeout in seconds (default: 30)
   --retry-attempts        Retry attempts for failed requests (default: 3)
   --jt-zmmsgtrace-url     jt_zmmsgtrace base URL (default: http://localhost)
   --jt-zmmsgtrace-port    jt_zmmsgtrace port (default: 8989)
   --jt-zmmsgtrace-api-key jt_zmmsgtrace API key (required for mail tracing)
   --transport             Transport mode: stdio (default), sse, or streamable-http
   --host                  HTTP listen host for streamable-http (default: 127.0.0.1)
   --port                  HTTP listen port for streamable-http (default: 8000)

2. Environment Variables:
   Zimbra Configuration (Required):
   ZIMBRA_ADMIN_URL        Admin SOAP API URL
   ZIMBRA_ADMIN_USER       Admin username
   ZIMBRA_ADMIN_PASS       Admin password
   ZIMBRA_VERIFY_SSL       Enable SSL verification
   ZIMBRA_CACHE_TTL        Cache TTL
   ZIMBRA_TIMEOUT          Request timeout
   ZIMBRA_MAX_RETRIES      Retry attempts

   jt_zmmsgtrace Configuration (Optional - for mail tracing):
   JT_ZMMSGTRACE_URL       jt_zmmsgtrace base URL (default: http://localhost)
   JT_ZMMSGTRACE_PORT      jt_zmmsgtrace port (default: 8989)
   JT_ZMMSGTRACE_API_KEY   API key for authentication (required for mail tracing)

   Note: If JT_ZMMSGTRACE_API_KEY is not set, mail tracing tools will not be available.

Usage:
chmod +x mcp_zimbra.py
python3 mcp_zimbra.py --help
"""

import json
# Override json.dumps default: output CJK characters as-is (not \uXXXX escapes)
# so LLMs can read them directly without decoding errors
_json_dumps_original = json.dumps
json.dumps = lambda *args, **kwargs: _json_dumps_original(*args, **{**{'ensure_ascii': False}, **kwargs})

import os
import sys
import time
import argparse
import base64
from typing import Optional, Dict, Any, List, Union
from datetime import datetime, timedelta, timezone
from functools import wraps
import logging
import hashlib
import re
import inspect
import urllib3
from urllib.parse import urlparse, unquote, quote
import asyncio
import xml.etree.ElementTree as ET

import requests
from mcp.server.fastmcp import FastMCP, Context
from mcp.server.transport_security import TransportSecuritySettings

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('zimbra-mcp-server')

# ======================= Configuration Management =======================

class ZimbraConfig:
    """Configuration manager for Zimbra MCP Server with CLI and environment variable support"""

    def __init__(self, cli_args=None):
        """Initialize configuration with priority: CLI > ENV > Defaults"""
        # Zimbra configuration
        self.admin_url = self._get_value(cli_args, 'admin_url', 'ZIMBRA_ADMIN_URL')
        self.admin_user = self._get_value(cli_args, 'admin_user', 'ZIMBRA_ADMIN_USER')
        self.admin_pass = self._get_value(cli_args, 'admin_pass', 'ZIMBRA_ADMIN_PASS')

        self.mail_url = self._get_value(cli_args, 'mail_url', 'ZIMBRA_MAIL_URL', '')

        # User mode configuration
        self.user_email = self._get_value(cli_args, 'user_email', 'ZIMBRA_USER_EMAIL', '')
        self.user_pass = self._get_value(cli_args, 'user_pass', 'ZIMBRA_USER_PASS', '')

        self.use_ssl = self._get_bool_value(cli_args, 'use_ssl', 'ZIMBRA_VERIFY_SSL', True)

        # Feature toggles (default: disabled)
        self.enable_mail_read = self._get_bool_value(cli_args, 'enable_mail_read', 'ZIMBRA_ENABLE_MAIL_READ', False)

        self.cache_duration = self._get_int_value(cli_args, 'cache_duration', 'ZIMBRA_CACHE_TTL', 300)
        self.request_timeout = self._get_int_value(cli_args, 'request_timeout', 'ZIMBRA_TIMEOUT', 30)
        self.retry_attempts = self._get_int_value(cli_args, 'retry_attempts', 'ZIMBRA_MAX_RETRIES', 3)

        # jt_zmmsgtrace configuration (optional)
        self.jt_zmmsgtrace_url = self._get_value(cli_args, 'jt_zmmsgtrace_url', 'JT_ZMMSGTRACE_URL', 'http://localhost')
        self.jt_zmmsgtrace_port = self._get_int_value(cli_args, 'jt_zmmsgtrace_port', 'JT_ZMMSGTRACE_PORT', 8989)
        self.jt_zmmsgtrace_api_key = self._get_value(cli_args, 'jt_zmmsgtrace_api_key', 'JT_ZMMSGTRACE_API_KEY', '')

        # Build full jt_zmmsgtrace base URL
        if self.jt_zmmsgtrace_url and self.jt_zmmsgtrace_port:
            # Remove trailing slash from URL
            base_url = self.jt_zmmsgtrace_url.rstrip('/')
            self.jt_zmmsgtrace_base_url = f"{base_url}:{self.jt_zmmsgtrace_port}"
        else:
            self.jt_zmmsgtrace_base_url = None

        # Determine authentication mode
        has_admin = all([self.admin_url, self.admin_user, self.admin_pass])
        has_user = all([self.mail_url, self.user_email, self.user_pass])
        if has_admin:
            self.auth_mode = "admin"
        elif has_user:
            self.auth_mode = "user"
        else:
            self.auth_mode = None  # Will trigger validation error

        self._validate_config()

    def _get_value(self, cli_args, cli_attr, env_var, default=None):
        """Get configuration value with priority: CLI > ENV > Default"""
        if cli_args and hasattr(cli_args, cli_attr):
            value = getattr(cli_args, cli_attr)
            if value is not None:
                return value
        return os.getenv(env_var, default)

    def _get_int_value(self, cli_args, cli_attr, env_var, default):
        """Get integer configuration value"""
        value = self._get_value(cli_args, cli_attr, env_var)
        return int(value) if value is not None else default

    def _get_bool_value(self, cli_args, cli_attr, env_var, default):
        """Get boolean configuration value"""
        value = self._get_value(cli_args, cli_attr, env_var)
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        return str(value).lower() in ('true', '1', 'yes', 'on')

    def _validate_config(self):
        """Validate required configuration parameters"""
        if self.auth_mode == "admin":
            logger.info(f"Auth mode: admin")
            logger.info(f"Admin API: {self.admin_url}")
            logger.info(f"Cache: {self.cache_duration}s | Timeout: {self.request_timeout}s | SSL: {self.use_ssl}")

            # Log jt_zmmsgtrace configuration if available
            if self.jt_zmmsgtrace_base_url and self.jt_zmmsgtrace_api_key:
                logger.info(f"jt_zmmsgtrace: {self.jt_zmmsgtrace_base_url} (API Key configured)")
            else:
                logger.info("jt_zmmsgtrace: Not configured (mail tracing tools will not be available)")

        elif self.auth_mode == "user":
            logger.info(f"Auth mode: user ({self.user_email})")
            logger.info(f"Mail URL: {self.mail_url}")
            logger.info(f"Cache: {self.cache_duration}s | Timeout: {self.request_timeout}s | SSL: {self.use_ssl}")

        else:
            logger.error("Configuration validation failed:")
            logger.error("  No valid authentication configuration found.")
            logger.error("")
            logger.error("  Admin mode (full access, 49 tools):")
            logger.error("    CLI: --admin-url <URL> --admin-user <USER> --admin-pass <PASS>")
            logger.error("    ENV: ZIMBRA_ADMIN_URL, ZIMBRA_ADMIN_USER, ZIMBRA_ADMIN_PASS")
            logger.error("")
            logger.error("  User mode (personal mailbox, 18 tools):")
            logger.error("    CLI: --mail-url <URL> --user-email <EMAIL> --user-pass <PASS>")
            logger.error("    ENV: ZIMBRA_MAIL_URL, ZIMBRA_USER_EMAIL, ZIMBRA_USER_PASS")
            sys.exit(1)

_cli_args = None
if len(sys.argv) > 1:
    def _parse_args():
        parser = argparse.ArgumentParser(add_help=False)
        # Zimbra configuration
        parser.add_argument('--admin-url', help='Zimbra Admin SOAP API URL')
        parser.add_argument('--admin-user', help='Admin username')
        parser.add_argument('--admin-pass', help='Admin password')
        parser.add_argument('--mail-url', help='Zimbra web client base URL for REST API')
        parser.add_argument('--user-email', help='User email for user mode authentication')
        parser.add_argument('--user-pass', help='User password for user mode authentication')
        parser.add_argument('--enable-mail-read', type=lambda x: x.lower() in ('true', '1', 'yes'), help='Enable mail read tools (default: false)')
        parser.add_argument('--use-ssl', type=lambda x: x.lower() in ('true', '1', 'yes'), help='Enable SSL verification')
        parser.add_argument('--cache-duration', type=int, help='Cache duration in seconds')
        parser.add_argument('--request-timeout', type=int, help='Request timeout in seconds')
        parser.add_argument('--retry-attempts', type=int, help='Retry attempts')
        # jt_zmmsgtrace configuration
        parser.add_argument('--jt-zmmsgtrace-url', help='jt_zmmsgtrace base URL (default: http://localhost)')
        parser.add_argument('--jt-zmmsgtrace-port', type=int, help='jt_zmmsgtrace port (default: 8989)')
        parser.add_argument('--jt-zmmsgtrace-api-key', help='jt_zmmsgtrace API key')
        # Transport configuration (consumed later in __main__)
        parser.add_argument('--transport', help='Transport mode')
        parser.add_argument('--host', help='HTTP host')
        parser.add_argument('--port', type=int, help='HTTP port')
        parser.add_argument('--api-key', help='API key for authentication')
        args, _ = parser.parse_known_args()
        return args
    _cli_args = _parse_args()

zimbra_config = ZimbraConfig(cli_args=_cli_args)

# ======================= JSON Serialization =======================

class DateTimeJSONEncoder(json.JSONEncoder):
    """Custom JSON encoder for datetime objects"""
    def default(self, obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)

# ======================= Caching System =======================

class MemoryCache:
    """Simple in-memory cache with TTL support"""

    def __init__(self, ttl_seconds: int = 300):
        self._storage = {}
        self._ttl = ttl_seconds

    def _compute_key(self, key_string: str) -> str:
        """Generate MD5 hash for cache key"""
        return hashlib.md5(key_string.encode('utf-8')).hexdigest()

    def retrieve(self, key: str) -> Optional[Any]:
        """Retrieve value from cache if not expired"""
        hashed_key = self._compute_key(key)
        if hashed_key in self._storage:
            cached_value, cached_time = self._storage[hashed_key]
            if time.time() - cached_time < self._ttl:
                return cached_value
            del self._storage[hashed_key]
        return None

    def store(self, key: str, value: Any):
        """Store value in cache with current timestamp"""
        hashed_key = self._compute_key(key)
        self._storage[hashed_key] = (value, time.time())

    def invalidate_all(self):
        """Clear all cached entries"""
        self._storage.clear()

    def get_statistics(self) -> Dict[str, int]:
        """Get cache statistics"""
        current_ts = time.time()
        valid_entries = sum(
            1 for _, ts in self._storage.values()
            if current_ts - ts < self._ttl
        )
        return {
            "total_entries": len(self._storage),
            "valid_entries": valid_entries,
            "ttl_seconds": self._ttl
        }

memory_cache = None

# ======================= HTTP Session Management =======================

http_session = None
auth_token = None
token_expiry = None
user_auth_token = None
user_token_expiry = None

def get_auth_token() -> str:
    """Obtain authentication token from Zimbra Admin API"""
    global auth_token, token_expiry

    if auth_token and token_expiry:
        if datetime.now() < token_expiry:
            return auth_token

    soap_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
    <soap:Header>
        <context xmlns="urn:zimbra"/>
    </soap:Header>
    <soap:Body>
        <AuthRequest xmlns="urn:zimbraAdmin">
            <name>{zimbra_config.admin_user}</name>
            <password>{zimbra_config.admin_pass}</password>
        </AuthRequest>
    </soap:Body>
</soap:Envelope>"""

    try:
        response = requests.post(
            zimbra_config.admin_url,
            data=soap_request,
            headers={"Content-Type": "application/soap+xml"},
            verify=zimbra_config.use_ssl,
            timeout=zimbra_config.request_timeout
        )
        response.raise_for_status()

        root = ET.fromstring(response.text)
        ns = {'soap': 'http://www.w3.org/2003/05/soap-envelope', 'zimbra': 'urn:zimbraAdmin'}

        auth_token_elem = root.find('.//zimbra:authToken', ns)
        if auth_token_elem is None or not auth_token_elem.text:
            raise Exception("No authToken in authentication response")

        auth_token = auth_token_elem.text
        token_expiry = datetime.now() + timedelta(hours=12)

        logger.debug("Successfully obtained auth token")
        return auth_token

    except Exception as e:
        logger.error(f"Failed to obtain auth token: {e}")
        raise Exception(f"Authentication failed: {str(e)}")

def setup_http_session():
    """Initialize HTTP session"""
    global http_session

    http_session = requests.Session()
    http_session.headers.update({
        "Content-Type": "application/soap+xml",
        "User-Agent": "zimbra-mcp-server/1.9.2"
    })
    http_session.verify = zimbra_config.use_ssl

def get_user_auth_token() -> str:
    """Obtain authentication token from Zimbra Account API (user mode)"""
    global user_auth_token, user_token_expiry

    if user_auth_token and user_token_expiry:
        if datetime.now() < user_token_expiry:
            return user_auth_token

    soap_url = f"{zimbra_config.mail_url.rstrip('/')}/service/soap"

    soap_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
    <soap:Header>
        <context xmlns="urn:zimbra"/>
    </soap:Header>
    <soap:Body>
        <AuthRequest xmlns="urn:zimbraAccount">
            <account by="name">{zimbra_config.user_email}</account>
            <password>{zimbra_config.user_pass}</password>
        </AuthRequest>
    </soap:Body>
</soap:Envelope>"""

    try:
        response = requests.post(
            soap_url,
            data=soap_request,
            headers={"Content-Type": "application/soap+xml"},
            verify=zimbra_config.use_ssl,
            timeout=zimbra_config.request_timeout
        )
        response.raise_for_status()

        root = ET.fromstring(response.text)
        ns = {'soap': 'http://www.w3.org/2003/05/soap-envelope', 'zimbra': 'urn:zimbraAccount'}

        auth_token_elem = root.find('.//zimbra:authToken', ns)
        if auth_token_elem is None or not auth_token_elem.text:
            raise Exception("No authToken in user authentication response")

        user_auth_token = auth_token_elem.text
        user_token_expiry = datetime.now() + timedelta(hours=12)

        logger.debug("Successfully obtained user auth token")
        return user_auth_token

    except Exception as e:
        logger.error(f"User authentication failed: {e}")
        raise Exception(f"User authentication failed: {str(e)}")

def _query_user_soap(soap_body: str) -> ET.Element:
    """Execute SOAP request using user mode authentication (no <account> header)"""
    global user_auth_token, user_token_expiry

    token = get_user_auth_token()
    soap_url = f"{zimbra_config.mail_url.rstrip('/')}/service/soap"

    soap_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
    <soap:Header>
        <context xmlns="urn:zimbra">
            <authToken>{token}</authToken>
        </context>
    </soap:Header>
    <soap:Body>
        {soap_body}
    </soap:Body>
</soap:Envelope>"""

    for attempt in range(zimbra_config.retry_attempts):
        try:
            response = http_session.post(
                soap_url,
                data=soap_request,
                timeout=zimbra_config.request_timeout
            )
            response.raise_for_status()
            return ET.fromstring(response.text)

        except requests.exceptions.RequestException as req_error:
            if hasattr(req_error, 'response') and req_error.response and req_error.response.status_code == 401:
                user_auth_token = None
                user_token_expiry = None
                logger.warning("User token expired, will refresh on retry")

            if attempt < zimbra_config.retry_attempts - 1:
                backoff_delay = 1.0 * (2 ** attempt)
                logger.warning(f"User SOAP request failed (attempt {attempt + 1}): {req_error}")
                time.sleep(backoff_delay)
            else:
                logger.error(f"User SOAP request failed after {zimbra_config.retry_attempts} attempts")
                raise Exception(f"User SOAP error: {str(req_error)}")

mcp_server = FastMCP(
    "Zimbra",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    # Streamable HTTP without server-side sessions: every request stands alone, so a
    # client that lost its connection (laptop sleep, network drop) never ends up on an
    # uninitialized session. Tools here never push server->client messages.
    stateless_http=True,
)

_tool = lambda: mcp_server.tool(structured_output=False)  # noqa: E731
# Tools return a JSON string. With structured output on, clients received it wrapped as
# {"result": "<json string>"} and had to decode twice.

# FastMCP drops arguments a tool does not declare without a word, so a model that passes
# e.g. createAppointment(description=...) gets an appointment with no text and thinks it
# worked. Refuse unknown arguments and name the valid ones instead.
_orig_tool_manager_call = mcp_server._tool_manager.call_tool


async def _strict_tool_call(name, arguments, *args, **kwargs):
    tool = mcp_server._tool_manager.get_tool(name)
    if tool is not None and isinstance(arguments, dict):
        allowed = set(((tool.parameters or {}).get("properties") or {}).keys())
        unknown = sorted(k for k in arguments if k not in allowed)
        if unknown:
            from mcp.server.fastmcp.exceptions import ToolError
            raise ToolError(f"{name}: unknown parameter(s) {', '.join(unknown)}. "
                            f"Valid parameters: {', '.join(sorted(allowed))}.")
    return await _orig_tool_manager_call(name, arguments, *args, **kwargs)


mcp_server._tool_manager.call_tool = _strict_tool_call


def admin_only_tool():
    """Decorator factory: registers tool only in admin mode, skips in user mode."""
    def decorator(func):
        if zimbra_config.auth_mode == "admin":
            return _tool()(func)
        return func  # user mode: don't register
    return decorator

def mail_read_tool():
    """Decorator factory: registers tool only when ZIMBRA_ENABLE_MAIL_READ is true."""
    def decorator(func):
        if zimbra_config.enable_mail_read:
            return _tool()(func)
        return func  # mail read disabled: don't register
    return decorator

memory_cache = MemoryCache(zimbra_config.cache_duration)
setup_http_session()

# ======================= Utility Functions =======================

def query_zimbra_api(soap_body: str, enable_cache: bool = True, timeout: Optional[int] = None,
                     attempts: Optional[int] = None) -> ET.Element:
    """Execute SOAP API request to Zimbra with caching and authentication"""

    cache_identifier = f"zimbra:{hashlib.md5(soap_body.encode()).hexdigest()}"

    if enable_cache:
        cached_response = memory_cache.retrieve(cache_identifier)
        if cached_response:
            logger.debug("Cache hit")
            return cached_response

    token = get_auth_token()

    soap_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
    <soap:Header>
        <context xmlns="urn:zimbra">
            <authToken>{token}</authToken>
        </context>
    </soap:Header>
    <soap:Body>
        {soap_body}
    </soap:Body>
</soap:Envelope>"""

    max_attempts = attempts or zimbra_config.retry_attempts
    for attempt in range(max_attempts):
        try:
            response = http_session.post(
                zimbra_config.admin_url,
                data=soap_request,
                timeout=timeout or zimbra_config.request_timeout
            )
            # SOAP faults come back as HTTP 500: hand the fault to parse_zimbra_response so the
            # caller sees Zimbra's reason. Not cached; auth faults still go through the retry.
            if (response.status_code == 500 and "Fault" in response.text
                    and "service.AUTH_" not in response.text):
                return ET.fromstring(response.text)
            response.raise_for_status()

            root = ET.fromstring(response.text)

            if enable_cache:
                memory_cache.store(cache_identifier, root)

            return root

        except requests.exceptions.RequestException as req_error:
            if hasattr(req_error, 'response') and req_error.response and req_error.response.status_code == 401:
                global auth_token, token_expiry
                auth_token = None
                token_expiry = None
                logger.warning("Token expired or invalid, will get new token on retry")

            if attempt < max_attempts - 1:
                backoff_delay = 1.0 * (2 ** attempt)
                logger.warning(f"Request failed (attempt {attempt + 1}): {req_error}")
                logger.warning(f"Retrying after {backoff_delay}s...")
                time.sleep(backoff_delay)
            else:
                logger.error(f"Zimbra API request failed after {zimbra_config.retry_attempts} attempts")
                raise Exception(f"Zimbra API error: {str(req_error)}")

def _query_mail_api_user_mode(soap_body: str, target_account: str) -> ET.Element:
    """Execute mail-namespace SOAP using user mode authentication.
    Only allows access to the authenticated user's own mailbox.
    """
    if target_account and target_account.lower() != zimbra_config.user_email.lower():
        raise Exception(
            f"User mode: cannot access mailbox of '{target_account}'. "
            f"Only '{zimbra_config.user_email}' is accessible in user mode."
        )
    return _query_user_soap(soap_body)

def query_zimbra_mail_api(soap_body: str, target_account: str) -> ET.Element:
    """Execute mail-namespace SOAP request targeting a specific user's mailbox.

    Uses admin auth token with <account> header to access the user's mailbox
    without needing DelegateAuth. In user mode, uses user token directly.
    """
    if zimbra_config.auth_mode == "user":
        return _query_mail_api_user_mode(soap_body, target_account)

    # === ADMIN MODE: original code below ===
    token = get_auth_token()

    soap_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
    <soap:Header>
        <context xmlns="urn:zimbra">
            <authToken>{token}</authToken>
            <account by="name">{target_account}</account>
        </context>
    </soap:Header>
    <soap:Body>
        {soap_body}
    </soap:Body>
</soap:Envelope>"""

    for attempt in range(zimbra_config.retry_attempts):
        try:
            response = http_session.post(
                zimbra_config.admin_url,
                data=soap_request,
                timeout=zimbra_config.request_timeout
            )
            # Zimbra reports SOAP faults as HTTP 500. Hand the fault back so the caller sees
            # its reason (parse_zimbra_response raises it) instead of retrying a request that
            # will fail the same way. Auth faults still go through the retry below.
            if (response.status_code == 500 and "Fault" in response.text
                    and "service.AUTH_" not in response.text):
                return ET.fromstring(response.text)
            response.raise_for_status()
            return ET.fromstring(response.text)

        except requests.exceptions.RequestException as req_error:
            if hasattr(req_error, 'response') and req_error.response and req_error.response.status_code == 401:
                global auth_token, token_expiry
                auth_token = None
                token_expiry = None
                logger.warning("Token expired, will refresh on retry")

            if attempt < zimbra_config.retry_attempts - 1:
                backoff_delay = 1.0 * (2 ** attempt)
                logger.warning(f"Mail API request failed (attempt {attempt + 1}): {req_error}")
                time.sleep(backoff_delay)
            else:
                logger.error(f"Zimbra Mail API request failed after {zimbra_config.retry_attempts} attempts")
                raise Exception(f"Zimbra Mail API error: {str(req_error)}")

def parse_zimbra_response(root: ET.Element, namespace: str = "urn:zimbraAdmin") -> Dict[str, Any]:
    """Parse Zimbra SOAP response into dictionary"""
    ns = {'soap': 'http://www.w3.org/2003/05/soap-envelope', 'zimbra': namespace}

    fault = root.find('.//soap:Fault', ns)
    if fault is not None:
        reason = fault.find('.//soap:Reason/soap:Text', ns)
        error_msg = reason.text if reason is not None else "Unknown error"
        raise Exception(f"Zimbra API error: {error_msg}")

    return root

def parse_attributes(element: ET.Element) -> Dict[str, Any]:
    """Parse Zimbra attribute elements into dictionary"""
    attrs = {}
    for attr in element.findall('.//{urn:zimbraAdmin}a'):
        name = attr.get('n')
        value = attr.text
        if name:
            attrs[name] = value
    return attrs

_mail_base_url_cache = None

def get_mail_base_url() -> str:
    """Get Zimbra web client base URL for REST API (e.g. attachment download).

    Priority: ZIMBRA_MAIL_URL config > auto-detect from server config.
    Result is cached for the session.
    """
    global _mail_base_url_cache

    if _mail_base_url_cache:
        return _mail_base_url_cache

    # 1. Use explicit config if set
    if zimbra_config.mail_url:
        _mail_base_url_cache = zimbra_config.mail_url.rstrip('/')
        logger.info(f"Using configured mail URL: {_mail_base_url_cache}")
        return _mail_base_url_cache

    # User mode requires explicit ZIMBRA_MAIL_URL (no admin API for auto-detect)
    if zimbra_config.auth_mode == "user":
        raise Exception(
            "User mode requires ZIMBRA_MAIL_URL to be set. "
            "Auto-detection is not available without admin credentials."
        )

    # 2. Auto-detect from Zimbra server config (admin mode only)
    try:
        parsed = urlparse(zimbra_config.admin_url)
        hostname = parsed.hostname

        # GetServerRequest to query web client settings
        soap_body = f"""
        <GetServerRequest xmlns="urn:zimbraAdmin">
            <server by="name">{hostname}</server>
        </GetServerRequest>
        """
        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        server_elem = root.find('.//zimbra:server', ns)

        if server_elem is not None:
            attrs = parse_attributes(server_elem)

            # Try zimbraPublicService* first (most reliable for external access)
            pub_host = attrs.get('zimbraPublicServiceHostname', '')
            pub_port = attrs.get('zimbraPublicServicePort', '')
            pub_proto = attrs.get('zimbraPublicServiceProtocol', '')

            if pub_host:
                proto = pub_proto or 'https'
                if pub_port and pub_port not in ('443', '80'):
                    _mail_base_url_cache = f"{proto}://{pub_host}:{pub_port}"
                else:
                    _mail_base_url_cache = f"{proto}://{pub_host}"
                logger.info(f"Auto-detected mail URL (public service): {_mail_base_url_cache}")
                return _mail_base_url_cache

            # Fallback: use zimbraMailSSLPort on same hostname
            ssl_port = attrs.get('zimbraMailSSLPort', '443')
            if ssl_port and ssl_port != '443':
                _mail_base_url_cache = f"https://{hostname}:{ssl_port}"
            else:
                _mail_base_url_cache = f"https://{hostname}"
            logger.info(f"Auto-detected mail URL (SSL port): {_mail_base_url_cache}")
            return _mail_base_url_cache

    except Exception as e:
        logger.warning(f"Failed to auto-detect mail URL: {e}")

    # 3. Last resort: same hostname, default HTTPS
    parsed = urlparse(zimbra_config.admin_url)
    _mail_base_url_cache = f"https://{parsed.hostname}"
    logger.warning(f"Using fallback mail URL: {_mail_base_url_cache}")
    return _mail_base_url_cache

def create_pagination_message(returned_count: int, total_count: int, has_more: bool,
                              item_name: str = "items") -> str:
    """Create clear pagination display message for users

    Args:
        returned_count: Number of items in current response
        total_count: Total number of items available
        has_more: Whether there are more items available
        item_name: Name of items being displayed (default: "items")

    Returns:
        Clear message explaining what is being shown

    Examples:
        - "Showing 10 items (10 total, all displayed)"
        - "Showing first 100 items (250 total, 150 remaining)"
        - "Showing first 100 items (total unknown, more available)"
    """
    if returned_count == total_count and not has_more:
        # All items shown
        return f"Showing {returned_count} {item_name} ({total_count} total, all displayed)"
    elif total_count > returned_count:
        # Know total, showing partial
        remaining = total_count - returned_count
        return f"Showing first {returned_count} {item_name} ({total_count} total, {remaining} remaining)"
    elif has_more:
        # Don't know total, but there are more
        return f"Showing first {returned_count} {item_name} (total unknown, more available)"
    else:
        # Fallback
        return f"Showing {returned_count} {item_name}"

# ======================= Tool Response Helper =======================

USAGE_HINTS = {
    # Account Management
    "getAccountInfo": "Use getAccountQuota for storage details, or getAccountAliases for alias list.",
    "getAccountQuota": "If quota is high, use getQuotaUsage to compare across accounts.",
    "getAccountAliases": "Use searchGal to find accounts by alias pattern.",
    "unlockAccount": "After unlocking, verify with getAccountInfo to confirm status is 'active'.",
    "getAllAccounts": "Use getAccountCount for just the count. Add domain filter to narrow results.",
    "getAccountCount": "Use countAccountByCOS for per-COS breakdown.",
    # Distribution Lists
    "getDLInfo": "Use getDLMembers to list members. Use getDLMembership for reverse lookup.",
    "getDLMembers": "Increase limit/offset for more members. Use getDLInfo for DL metadata.",
    "getAllDistributionLists": "Use getDLInfo for details on a specific DL.",
    "getDLMembership": "Shows all DLs an account belongs to.",
    # Mail Queue
    "getQueueStat": "Use getQueueList for message details. Use searchMailQueue to filter.",
    "getQueueList": "Use searchMailQueue to filter by sender/recipient pattern.",
    "searchMailQueue": "Refine with sender/recipient/time filters to narrow results.",
    # Server & System
    "getServerList": "Use getServerStatus for service health per server.",
    "getServerStatus": "Use summary=false for full service details. Use health_check for overall status.",
    "getActiveSessions": "Use list_sessions=true for detailed session list.",
    "getMailboxStats": "Use getQuotaUsage for per-account storage ranking.",
    "getQuotaUsage": "Sort by percentUsed to find accounts near quota limit.",
    # Domain & COS
    "getDomainList": "Use getDomainInfo for details on a specific domain.",
    "getDomainInfo": "Use getAccountCount with domain filter for account count.",
    "getCOSList": "Use getCOSInfo for settings of a specific COS.",
    "getCOSInfo": "Use attr_filter to narrow attributes (e.g. 'password' for password policy).",
    "countAccountByCOS": "Use getAccountCount for total across all COS.",
    # Rights & Permissions
    "getGrants": "Use checkRight to verify a specific permission.",
    "checkRight": "Use getGrants for full ACL listing.",
    "getDelegates": "Use getAllDelegations for bulk delegation audit.",
    # Bulk Audit
    "getAllDelegations": "Filter by domain to narrow results.",
    "getAllForwardings": "Review forwarding rules for security audit.",
    "getAllOutOfOffice": "Check for stale auto-replies from former employees.",
    "getInactiveAccounts": "Increase days parameter for longer inactivity threshold.",
    "searchByAttribute": "Use LDAP filter syntax. Example: (zimbraMailForwardingAddress=*).",
    # Mail Read
    "listFolders": "Use folder_id in searchMail to search within a specific folder.",
    "searchMail": "Use msg id with getMailDetail for full message. Use conversation_id with getConversation for thread.",
    "getMailDetail": "Use part_id with getMailAttachment to download attachments.",
    "getConversation": "Use limit param to control number of messages returned.",
    "getMailAttachment": "Provide msg_id and part_id from getMailDetail results.",
    # Mail Write & Contacts
    "saveDraft": "Reply/forward auto-quotes original message. Provide only your reply text.",
    "deleteDraft": "Drafts go to Trash. Use listDrafts to find ids.",
    "listDrafts": "Pass an id to saveDraft(draft_id=...) to change a draft, or to deleteDraft.",
    "createFolder": "Pass parent as the exact path from listFolders. Mind the warning when the parent is near the webmail display limit.",
    "moveMail": "Use ids from searchMail. Check the folder with searchMail(folder=...) afterwards if needed.",
    "searchGal": "Use search_type to filter: account, resource, or all.",
    "searchContacts": "Searches personal address book. Use searchGal for global directory.",
    # Mail Trace (jt_zmmsgtrace)
    "jt_zmmsgtrace_search_by_sender": "Use jt_zmmsgtrace_search for multi-criteria search.",
    "jt_zmmsgtrace_search_by_recipient": "Use jt_zmmsgtrace_search for multi-criteria search.",
    "jt_zmmsgtrace_search_by_message_id": "Check delivery_path for bounce details.",
    "jt_zmmsgtrace_search_by_host": "Specify srchost or desthost to trace mail routing.",
    "jt_zmmsgtrace_search_by_time": "Combine with jt_zmmsgtrace_search for filtered time search.",
    "jt_zmmsgtrace_search": "Most flexible search — combine sender, recipient, time, host filters.",
    # System
    "health_check": "Use getServerStatus for per-server service details.",
    "clear_cache": "Cache auto-expires. Use this only when fresh data is critical.",
    "cache_stats": "Shows hit/miss ratio and entry count.",
    "getVersionInfo": "installed_release is the patch level actually installed; use getPatchLevel for details.",
    # Tasks (v1.17.0)
    "searchTasks": "Use getTask for full notes, reminder and attachments; updateTask to change a task.",
    "getTask": "updateTask changes only the fields you pass; use append_notes for progress notes.",
    "createTask": "Retrying with the same subject returns the existing unfinished task instead of a duplicate.",
    "updateTask": "Run with dry_run=true first to see the changes; fields not passed are kept.",
    "moveTask": "Use listTaskFolders for the exact list names.",
    "deleteTask": "dry_run defaults to true; pass dry_run=false to move the tasks to Trash.",
    "listTaskFolders": "Pass a list's path or id as `folder` to createTask, moveTask or searchTasks.",
    "createTaskFolder": "The new list can be used right away as `folder` in createTask.",
    "listTags": "Pass tag names as `tags` to createTask/updateTask or to the searchTasks tags filter.",
    "createTag": "createTask and updateTask also create missing tags; use this to set a tag's color first.",
    # Security response (v1.16.0)
    "searchAllMailboxes": "To remove the hits, call removeMessages with the same filters (dry run first).",
    "removeMessages": "Dry run first; then confirm=true with expected_count from the dry run.",
    "endSessions": "Also change the password: open IMAP/POP connections and app passwords are not affected.",
    "lockAccount": "Undo with unlockAccount. Mail is still delivered to a locked account.",
    "setPasswordMustChange": "No effect when the domain authenticates against external LDAP/AD.",
    "searchLoginHistory": "Use result='failed' and the failed_by_ip stats to spot password guessing.",
    "auditPrivilegedAccounts": "Review login_as_grants and admins with no recent login.",
    "getEffectiveAttr": "source tells whether the value is set on the account or inherited from the COS.",
    "getGlobalConfig": "Narrow attr_filter; secrets are redacted.",
    "getServerConfig": "include_inherited=false shows only values set on the server itself.",
    "getPatchLevel": "Compare release with the latest Zimbra patch notes.",
    "getCertificateInfo": "days_left under warn_days is listed in warnings.",
    "queueAction": "Dry run first; use getQueueList / searchMailQueue to find queue ids.",
    "getServerStats": "Use stat_filter='.*' to see every server statistic.",
    "getLicenseInfo": "Check DaysUntilLicenseExpiry and the AccountsLimit usage.",
    "getBackupStatus": "No backups may mean backups are done outside Zimbra (VM snapshots).",
    "getTwoFactorStatus": "App-specific passwords bypass 2FA; review accounts_with_app_passwords.",
}

def tool_response(data: Any, tool_name: str = None, cls=None) -> str:
    """Format tool response as compact JSON with usage_hint injection.

    Args:
        data: Response dict to serialize.
        tool_name: Override tool name for hint lookup. Auto-detected from caller if None.
        cls: Custom JSON encoder class (e.g. DateTimeJSONEncoder).
    """
    if tool_name is None:
        frame = inspect.currentframe()
        caller = frame.f_back if frame else None
        tool_name = caller.f_code.co_name if caller else None

    if isinstance(data, dict):
        # Inject usage_hint for successful responses
        if tool_name and tool_name in USAGE_HINTS and "usage_hint" not in data:
            data["usage_hint"] = USAGE_HINTS[tool_name]
        # Inject generic error hint for error responses
        if data.get("status") == "error" and "usage_hint" not in data:
            data["usage_hint"] = "Check the error message. Verify parameter values and try again."

    kwargs = {}
    if cls is not None:
        kwargs["cls"] = cls
    return json.dumps(data, **kwargs)

def query_jt_zmmsgtrace_api(params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute API request to jt_zmmsgtrace service

    Args:
        params: Query parameters for the API request
            - sender: Sender email pattern (regex supported)
            - recipient: Recipient email pattern (regex supported)
            - message_id: Message-ID pattern (regex supported)
            - srchost: Source host pattern (regex supported)
            - desthost: Destination host pattern (regex supported)
            - time: Time range in format YYYYMMDD,YYYYMMDD
            - limit: Maximum results (default: 100, max: 1000)
            - offset: Pagination offset (default: 0)

    Returns:
        Dictionary with API response data or error information

    Raises:
        Exception: If jt_zmmsgtrace is not configured or API request fails
    """

    # Check if jt_zmmsgtrace is configured
    if not zimbra_config.jt_zmmsgtrace_base_url:
        raise Exception("jt_zmmsgtrace is not configured. Please set JT_ZMMSGTRACE_URL and JT_ZMMSGTRACE_PORT")

    if not zimbra_config.jt_zmmsgtrace_api_key:
        raise Exception("jt_zmmsgtrace API key is not configured. Please set JT_ZMMSGTRACE_API_KEY")

    # Build API URL
    api_url = f"{zimbra_config.jt_zmmsgtrace_base_url}/api/search"

    # Prepare headers with API key (using Authorization Bearer format)
    headers = {
        "Authorization": f"Bearer {zimbra_config.jt_zmmsgtrace_api_key}",
        "Accept": "application/json",
        "User-Agent": "zimbra-mcp-server/1.9.2"
    }

    # Clean up params - remove None values
    clean_params = {k: v for k, v in params.items() if v is not None}

    logger.debug(f"Querying jt_zmmsgtrace API: {api_url}")
    logger.debug(f"Parameters: {clean_params}")

    for attempt in range(zimbra_config.retry_attempts):
        try:
            response = http_session.get(
                api_url,
                params=clean_params,
                headers=headers,
                timeout=zimbra_config.request_timeout
            )

            # Check HTTP status code
            if response.status_code == 401:
                raise Exception("jt_zmmsgtrace API authentication failed. Check your API key.")
            elif response.status_code == 400:
                # Bad request - try to get error message from response
                try:
                    error_data = response.json()
                    error_msg = error_data.get('message', 'Bad request')
                    raise Exception(f"jt_zmmsgtrace API error: {error_msg}")
                except json.JSONDecodeError:
                    raise Exception(f"jt_zmmsgtrace API bad request: {response.text}")

            response.raise_for_status()

            # Parse JSON response
            data = response.json()

            # Check if API returned success
            if not data.get('success', False):
                error_msg = data.get('message', 'Unknown error')
                raise Exception(f"jt_zmmsgtrace API returned error: {error_msg}")

            logger.debug(f"Successfully retrieved {len(data.get('data', {}).get('messages', []))} messages")

            return data

        except requests.exceptions.RequestException as req_error:
            if attempt < zimbra_config.retry_attempts - 1:
                backoff_delay = 1.0 * (2 ** attempt)
                logger.warning(f"jt_zmmsgtrace API request failed (attempt {attempt + 1}): {req_error}")
                logger.warning(f"Retrying after {backoff_delay}s...")
                time.sleep(backoff_delay)
            else:
                logger.error(f"jt_zmmsgtrace API request failed after {zimbra_config.retry_attempts} attempts")
                raise Exception(f"jt_zmmsgtrace API error: {str(req_error)}")

def format_jt_zmmsgtrace_result(api_response: Dict[str, Any], tool_name: str = None) -> str:
    """Format jt_zmmsgtrace API response into user-friendly JSON

    Args:
        api_response: Raw API response from jt_zmmsgtrace
        tool_name: Caller tool name for usage_hint injection.
    """

    if not api_response.get('success', False):
        return tool_response({
            "status": "error",
            "message": api_response.get('message', 'Unknown error')
        }, tool_name=tool_name)

    data = api_response.get('data', {})

    result = {
        "status": "success",
        "query": data.get('query', {}),
        "pagination": data.get('pagination', {}),
        "messages": []
    }

    # Format messages for better readability
    for msg in data.get('messages', []):
        formatted_msg = {
            "message_id": msg.get('message_id'),
            "sender": msg.get('sender'),
            "subject": msg.get('subject'),
            "source_file": msg.get('source_file'),
            "queue_ids": msg.get('queue_ids', []),
            "recipient_count": len(msg.get('recipients', [])),
            "recipients": []
        }

        for recip in msg.get('recipients', []):
            formatted_recip = {
                "address": recip.get('address'),
                "orig_recip": recip.get('orig_recip'),
                "from_amavis_only": recip.get('from_amavis_only', False),
                "delivery_stages": len(recip.get('delivery_path', [])),
                "delivery_path": []
            }

            for stage in recip.get('delivery_path', []):
                formatted_stage = {
                    "time": stage.get('arrive_time'),
                    "from": {
                        "host": stage.get('prev_host'),
                        "ip": stage.get('prev_ip')
                    },
                    "to": {
                        "host": stage.get('next_host'),
                        "ip": stage.get('next_ip')
                    },
                    "status": stage.get('status'),
                    "status_msg": stage.get('status_msg'),
                    "queue_id": stage.get('queue_id')
                }

                # Add amavis info if present
                if stage.get('amavis'):
                    formatted_stage['amavis'] = stage['amavis']

                formatted_recip['delivery_path'].append(formatted_stage)

            formatted_msg['recipients'].append(formatted_recip)

        result['messages'].append(formatted_msg)

    return tool_response(result, tool_name=tool_name, cls=DateTimeJSONEncoder)

# ======================= MCP Tool Implementations =======================

# ------------------- Account Management -------------------

_ACCOUNT_STATUS_TEXT = {
    "active": "active - normal, can log in",
    "locked": "locked - locked by an administrator; cannot log in until unlocked",
    "lockout": "lockout - locked automatically after too many failed password attempts",
    "maintenance": "maintenance - mailbox under maintenance; cannot log in",
    "pending": "pending - account not activated yet; cannot log in",
    "closed": "closed - account closed; cannot log in",
}


def _parse_zimbra_time(value: Optional[str]) -> Optional[datetime]:
    """LDAP generalized time ('20261006083000Z' or '20261006083000.123Z') -> aware UTC datetime."""
    if not value:
        return None
    try:
        return datetime.strptime(value.split('.')[0].rstrip('Z'), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_zimbra_duration(value: Optional[str]) -> Optional[timedelta]:
    """'1h', '30m', '60s', '1d', '500ms', bare seconds -> timedelta."""
    m = re.fullmatch(r"\s*(\d+)\s*(ms|s|m|h|d)?\s*", value or "")
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2) or "s"
    return {"ms": timedelta(milliseconds=n), "s": timedelta(seconds=n), "m": timedelta(minutes=n),
            "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]


def _login_state(attrs: Dict[str, Any]) -> Dict[str, Any]:
    """Whether the account can log in, derived only from zimbraAccountStatus.

    zimbraPasswordLocked is a password-policy flag ("the user may not change their own
    password"), not an account lock, and models reading raw attributes kept reporting
    accounts with zimbraPasswordLocked=TRUE as locked.
    """
    status = (attrs.get("zimbraAccountStatus") or "").lower()
    state = {
        "can_login": status == "active",
        "account_status": status or None,
        "meaning": _ACCOUNT_STATUS_TEXT.get(status, f"{status} - unknown status"),
        "locked_reason": None,
        "user_can_change_password": str(attrs.get("zimbraPasswordLocked", "FALSE")).upper() != "TRUE",
        "must_change_password_at_next_login": str(attrs.get("zimbraPasswordMustChange", "FALSE")).upper() == "TRUE",
        "how_to_read": ("Only zimbraAccountStatus decides whether the account is locked. "
                        "zimbraPasswordLocked=TRUE only means the user cannot change their own "
                        "password; it is NOT an account lock."),
    }
    if status == "locked":
        state["locked_reason"] = "locked by an administrator"
    elif status == "lockout":
        locked_at = _parse_zimbra_time(attrs.get("zimbraPasswordLockoutLockedTime"))
        duration = _parse_zimbra_duration(attrs.get("zimbraPasswordLockoutDuration"))
        state["locked_reason"] = "too many failed password attempts"
        if locked_at:
            state["locked_since"] = locked_at.astimezone().isoformat()
        if locked_at and duration:
            unlock_at = locked_at + duration
            state["auto_unlock_at"] = unlock_at.astimezone().isoformat()
            if unlock_at <= datetime.now(timezone.utc):
                state["can_login"] = True
                state["meaning"] += "; lockout period has passed, the next correct login clears it"
        elif duration == timedelta(0):
            state["auto_unlock_at"] = None
            state["meaning"] += "; no automatic unlock (lockout duration 0), use unlockAccount"
    return state


@admin_only_tool()
def getAccountInfo(email: str) -> str:
    """Get all attributes and settings for an email account, plus `login_state`: whether the account can log in.

    To decide if an account is locked or usable, read `login_state` (derived from zimbraAccountStatus: active / locked / lockout / maintenance / pending / closed). zimbraPasswordLocked=TRUE is NOT an account lock - it only stops the user from changing their own password.

    Args:
        email: Account email address. Example: "user@example.com". Case-insensitive.
    """
    logger.info(f"Getting account info for {email}")

    try:
        soap_body = f"""
        <GetAccountRequest xmlns="urn:zimbraAdmin">
            <account by="name">{email}</account>
        </GetAccountRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elem = root.find('.//zimbra:account', ns)

        if account_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Account not found: {email}"
            })

        attrs = parse_attributes(account_elem)
        account_info = {
            "id": account_elem.get('id'),
            "name": account_elem.get('name'),
            "login_state": _login_state(attrs),
            "attributes": attrs
        }

        return tool_response({
            "status": "success",
            "account": account_info
        }, cls=DateTimeJSONEncoder)

    except Exception as e:
        logger.error(f"Failed to get account info: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get account info: {str(e)}"
        })

@admin_only_tool()
def getAccountQuota(email: str) -> str:
    """Get mailbox quota limit and current storage usage for an account.

    Args:
        email: Account email address. Example: "user@example.com". Case-insensitive.
    """
    logger.info(f"Getting account quota for {email}")

    try:
        # Step 1: Get account UUID and quota attribute via GetAccountRequest
        acct_soap = f"""
        <GetAccountRequest xmlns="urn:zimbraAdmin">
            <account by="name">{email}</account>
        </GetAccountRequest>
        """

        acct_root = query_zimbra_api(acct_soap)
        parse_zimbra_response(acct_root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elem = acct_root.find('.//zimbra:account', ns)

        if account_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Account not found: {email}"
            })

        account_id = account_elem.get('id')
        attrs = parse_attributes(account_elem)
        limit_str = attrs.get('zimbraMailQuota', '0')
        limit = int(limit_str) if limit_str else 0

        # Step 2: Get mailbox size using UUID (GetMailboxRequest expects UUID, not email)
        mbox_soap = f"""
        <GetMailboxRequest xmlns="urn:zimbraAdmin">
            <mbox id="{account_id}"/>
        </GetMailboxRequest>
        """

        mbox_root = query_zimbra_api(mbox_soap)
        parse_zimbra_response(mbox_root)

        mbox_elem = mbox_root.find('.//zimbra:mbox', ns)

        if mbox_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Mailbox not found: {email}"
            })

        used = int(mbox_elem.get('s', 0))

        percentage = 0
        available = 0
        if limit > 0:
            percentage = round((used / limit) * 100, 2)
            available = max(0, limit - used)

        return tool_response({
            "status": "success",
            "email": email,
            "quota": {
                "used_bytes": used,
                "limit_bytes": limit,
                "percentage_used": percentage,
                "available_bytes": available,
                "unlimited": limit == 0
            }
        })

    except Exception as e:
        logger.error(f"Failed to get account quota: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get account quota: {str(e)}"
        })

@admin_only_tool()
def getAccountAliases(email: str) -> str:
    """List all email aliases configured for an account.

    Args:
        email: Primary account email address. Example: "user@example.com". Case-insensitive.
    """
    logger.info(f"Getting aliases for {email}")

    try:
        account_info = getAccountInfo(email)
        account_data = json.loads(account_info)

        if account_data.get('status') != 'success':
            return account_info

        attrs = account_data.get('account', {}).get('attributes', {})

        aliases = []
        for key, value in attrs.items():
            if key == 'zimbraMailAlias':
                if isinstance(value, list):
                    aliases.extend(value)
                else:
                    aliases.append(value)

        return tool_response({
            "status": "success",
            "email": email,
            "aliases": aliases,
            "count": len(aliases)
        })

    except Exception as e:
        logger.error(f"Failed to get account aliases: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get account aliases: {str(e)}"
        })

@admin_only_tool()
def unlockAccount(email: str) -> str:
    """Unlock a locked or lockout account and restore it to active status.

    Args:
        email: Account email address. Example: "user@example.com". Case-insensitive.
    """
    logger.info(f"Attempting to unlock account {email}")

    try:
        # Get current account status with fresh SOAP query (no cache)
        acct_soap = f"""
        <GetAccountRequest xmlns="urn:zimbraAdmin">
            <account by="name">{email}</account>
        </GetAccountRequest>
        """

        acct_root = query_zimbra_api(acct_soap, enable_cache=False)
        parse_zimbra_response(acct_root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elem = acct_root.find('.//zimbra:account', ns)

        if account_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Account not found: {email}"
            })

        account_id = account_elem.get('id')
        attrs = parse_attributes(account_elem)
        current_status = attrs.get('zimbraAccountStatus', 'unknown')

        logger.info(f"Account {email} current status: {current_status}")

        # Check if account is locked or lockout
        if current_status.lower() not in ('locked', 'lockout'):
            logger.warning(f"Account {email} is not locked (status: {current_status}), skipping unlock operation")
            return tool_response({
                "status": "skipped",
                "email": email,
                "current_status": current_status,
                "message": f"Account unlock skipped: account status is '{current_status}', not 'locked' or 'lockout'. Only locked/lockout accounts can be unlocked.",
                "hint": "If you need to change the account status, use a different operation or manually modify the account."
            })

        # Account is locked/lockout, proceed with unlock
        logger.info(f"Account {email} is {current_status}, proceeding with unlock operation")

        # Build modify attributes: set status to active
        modify_attrs = '<a n="zimbraAccountStatus">active</a>'

        # For lockout status, also clear lockout-related attributes
        if current_status.lower() == 'lockout':
            modify_attrs += '\n            <a n="zimbraPasswordLockoutFailureTime"></a>'
            modify_attrs += '\n            <a n="zimbraPasswordLockoutLockedTime"></a>'

        soap_body = f"""
        <ModifyAccountRequest xmlns="urn:zimbraAdmin">
            <id>{account_id}</id>
            {modify_attrs}
        </ModifyAccountRequest>
        """

        root = query_zimbra_api(soap_body, enable_cache=False)
        parse_zimbra_response(root)

        logger.info(f"Successfully unlocked account {email}")

        return tool_response({
            "status": "success",
            "email": email,
            "previous_status": current_status,
            "current_status": "active",
            "message": f"Account {email} has been unlocked successfully (status changed from '{current_status}' to 'active')"
        })

    except Exception as e:
        logger.error(f"Failed to unlock account: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to unlock account: {str(e)}"
        })

@admin_only_tool()
def getAllAccounts(domain: Optional[str] = None,
                   limit: int = 100,
                   offset: int = 0,
                   status_filter: Optional[str] = None) -> str:
    """List email accounts with optional domain and status filtering.

    Args:
        domain: Filter by domain. Example: "example.com" or "a.com,b.com". Default: all domains.
        limit: Max results per page. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0. Use offset=limit for page 2.
        status_filter: Filter by status. Values: "active", "closed", "locked", "lockout", "maintenance", "pending". Default: all.
    """
    logger.info(f"Getting all accounts (domain={domain}, status={status_filter}, limit={limit}, offset={offset})")

    try:
        domain_query = ""
        if domain:
            domains = [d.strip() for d in domain.split(',')]
            if len(domains) == 1:
                domain_query = f'<domain by="name">{domains[0]}</domain>'
            else:
                for d in domains:
                    domain_query += f'<domain by="name">{d}</domain>'

        # Server-side LDAP filter for status
        query_element = ""
        if status_filter:
            query_element = f'<query><![CDATA[(zimbraAccountStatus={status_filter})]]></query>'

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="accounts">
            {domain_query}
            {query_element}
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        accounts = []
        for account_elem in account_elems:
            attrs = parse_attributes(account_elem)

            account_status = attrs.get('zimbraAccountStatus', 'unknown')

            account_info = {
                "id": account_elem.get('id'),
                "name": account_elem.get('name'),
                "displayName": attrs.get('displayName', ''),
                "accountStatus": account_status,
                "created": attrs.get('zimbraCreateTimestamp', ''),
                "mailHost": attrs.get('zimbraMailHost', ''),
                "cosId": attrs.get('zimbraCOSId', '')
            }
            accounts.append(account_info)

        # Parse pagination information from SearchDirectoryResponse
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')

        returned_count = len(accounts)
        has_more = False
        total_matches = returned_count  # Default fallback

        if search_response is not None:
            # Check for searchTotal attribute (most accurate)
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))

            # Check for 'more' attribute (indicates if there are more results)
            has_more = search_response.get('more') == '1'

            # If we have 'more' flag but no searchTotal, we need to estimate
            # This happens when Zimbra doesn't return searchTotal
            if not search_response.get('searchTotal'):
                if has_more:
                    # There are more results, but we don't know the total
                    # Return a conservative estimate: at least offset + returned + 1
                    total_matches = offset + returned_count + 1
                    logger.warning(f"SearchDirectoryResponse missing searchTotal attribute, estimating total_matches as {total_matches}+")
                else:
                    # No more results, total is offset + what we got
                    total_matches = offset + returned_count

        # Create display message for user clarity
        display_msg = create_pagination_message(returned_count, total_matches, has_more, "accounts")

        return tool_response({
            "status": "success",
            "display_message": display_msg,
            "filters": {
                "domain": domain,
                "account_status": status_filter
            },
            "pagination": {
                "offset": offset,
                "page_size": limit,
                "returned_count": returned_count,
                "total_matches": total_matches,
                "has_more": has_more,
                "next_offset": offset + returned_count if has_more else None
            },
            "accounts": accounts
        })

    except Exception as e:
        logger.error(f"Failed to get all accounts: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get all accounts: {str(e)}"
        })

@admin_only_tool()
def getAccountCount(domain: Optional[str] = None,
                    status_filter: Optional[str] = None,
                    query: Optional[str] = None) -> str:
    """Count accounts with server-side filtering by status, LDAP query, or domain.

    Args:
        domain: Filter by domain. Example: "example.com" or "a.com,b.com". Default: all domains.
        status_filter: Filter by account status (shortcut). Values: "active", "closed", "locked", "lockout", "maintenance", "pending". Default: all.
        query: LDAP filter for advanced filtering. Example: "(zimbraMailHost=mail1.example.com)", "(zimbraCOSId=UUID)". Combines with status_filter using AND. Default: none.
    """
    logger.info(f"Getting account count (domain={domain}, status={status_filter}, query={query})")

    try:
        # Build LDAP filter from parameters
        ldap_parts = []
        if status_filter:
            ldap_parts.append(f"(zimbraAccountStatus={status_filter})")
        if query:
            ldap_parts.append(query)

        if len(ldap_parts) > 1:
            ldap_query = f"(&{''.join(ldap_parts)})"
        elif len(ldap_parts) == 1:
            ldap_query = ldap_parts[0]
        else:
            ldap_query = ""

        domain_query = ""
        if domain:
            for d in [x.strip() for x in domain.split(',')]:
                domain_query += f'<domain by="name">{d}</domain>'

        query_element = f"<query><![CDATA[{ldap_query}]]></query>" if ldap_query else ""

        # Paginated server-side count: LDAP filter on server, count elements
        ns = {'zimbra': 'urn:zimbraAdmin'}
        total_matches = 0
        offset = 0
        page_size = 1000

        while True:
            soap_body = f"""
            <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                    limit="{page_size}"
                                    offset="{offset}"
                                    types="accounts">
                {domain_query}
                {query_element}
            </SearchDirectoryRequest>
            """

            root = query_zimbra_api(soap_body, enable_cache=False)
            parse_zimbra_response(root)

            search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')

            # Try searchTotal first (if Zimbra returns it, use it directly)
            if search_response is not None and search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
                break

            # Otherwise count returned elements and paginate
            returned = len(root.findall('.//zimbra:account', ns))
            total_matches += returned

            has_more = search_response is not None and search_response.get('more') == '1'
            if not has_more or returned == 0:
                break
            offset += returned

        filters_applied = {}
        if domain:
            filters_applied["domain"] = domain
        if status_filter:
            filters_applied["account_status"] = status_filter
        if query:
            filters_applied["ldap_query"] = query
        if ldap_query and ldap_query != query:
            filters_applied["combined_ldap"] = ldap_query

        return tool_response({
            "status": "success",
            "filters": filters_applied if filters_applied else "none (all accounts)",
            "total_count": total_matches
        })

    except Exception as e:
        logger.error(f"Failed to get account count: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get account count: {str(e)}"
        })

# ------------------- Distribution List -------------------

@admin_only_tool()
def getDLInfo(dl_email: str) -> str:
    """Get distribution list (DL) information and settings. Supports both static DLs and dynamic groups.

    Args:
        dl_email: Distribution list email address. Example: "group@example.com". Case-insensitive.
    """
    logger.info(f"Getting DL info for {dl_email}")

    try:
        soap_body = f"""
        <GetDistributionListRequest xmlns="urn:zimbraAdmin">
            <dl by="name">{dl_email}</dl>
        </GetDistributionListRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}

        # Look for both static DL and dynamic group
        dl_elem = root.find('.//zimbra:dl', ns)
        is_dynamic = False

        if dl_elem is None:
            dl_elem = root.find('.//zimbra:dynamicGroup', ns)
            is_dynamic = True

        if dl_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Distribution list not found: {dl_email}"
            })

        # Determine dynamic status from element type, attribute, or memberURL
        attrs = parse_attributes(dl_elem)
        if not is_dynamic:
            is_dynamic = (
                dl_elem.get('dynamic', 'false') in ('true', '1') or
                'memberURL' in attrs or
                'zimbraMemberURL' in attrs
            )

        dl_info = {
            "id": dl_elem.get('id'),
            "name": dl_elem.get('name'),
            "dynamic": is_dynamic,
            "attributes": attrs
        }

        logger.debug(f"Retrieved {'dynamic group' if is_dynamic else 'DL'} info for {dl_email}")

        return tool_response({
            "status": "success",
            "dl": dl_info
        })

    except Exception as e:
        logger.error(f"Failed to get DL info: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get DL info: {str(e)}"
        })

@admin_only_tool()
def getDLMembers(dl_email: str, limit: int = 100, offset: int = 0) -> str:
    """List members of a distribution list with pagination.

    Args:
        dl_email: Distribution list email address. Example: "group@example.com". Case-insensitive.
        limit: Max results per page. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting DL members for {dl_email} (limit={limit}, offset={offset})")

    try:
        soap_body = f"""
        <GetDistributionListRequest xmlns="urn:zimbraAdmin" limit="{limit}" offset="{offset}">
            <dl by="name">{dl_email}</dl>
        </GetDistributionListRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}

        # Look for both static DL and dynamic group
        dl_elem = root.find('.//zimbra:dl', ns)
        is_dynamic = False

        if dl_elem is None:
            dl_elem = root.find('.//zimbra:dynamicGroup', ns)
            is_dynamic = True

        if dl_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Distribution list not found: {dl_email}"
            })

        members = []
        for member_elem in dl_elem.findall('.//zimbra:dlm', ns):
            members.append(member_elem.text)

        logger.debug(f"Found {len(members)} members in {'dynamic group' if is_dynamic else 'DL'} {dl_email}")

        total_members = int(dl_elem.get('total', len(members)))
        returned_count = len(members)
        has_more = (offset + returned_count) < total_members

        # Create display message for user clarity
        display_msg = create_pagination_message(returned_count, total_members, has_more, "members")

        return tool_response({
            "status": "success",
            "dl_email": dl_email,
            "display_message": display_msg,
            "pagination": {
                "offset": offset,
                "page_size": limit,
                "returned_count": returned_count,
                "total_members": total_members,
                "has_more": has_more,
                "next_offset": offset + returned_count if has_more else None
            },
            "members": members
        })

    except Exception as e:
        logger.error(f"Failed to get DL members: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get DL members: {str(e)}"
        })

@admin_only_tool()
def getAllDistributionLists(domain: Optional[str] = None, limit: int = 100, offset: int = 0, include_member_count: bool = False) -> str:
    """List all distribution lists (static and dynamic) with optional domain filtering.

    Args:
        domain: Filter by domain. Example: "example.com" or "a.com,b.com". Default: all domains.
        limit: Max results per page. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0.
        include_member_count: Include accurate member count per DL. Default: false. Warning: slow for many DLs.
    """
    logger.info(f"Getting all distribution lists (domain={domain}, limit={limit}, offset={offset}, include_member_count={include_member_count})")

    try:
        domain_query = ""
        if domain:
            domains = [d.strip() for d in domain.split(',')]
            if len(domains) == 1:
                domain_query = f'<domain by="name">{domains[0]}</domain>'
            else:
                for d in domains:
                    domain_query += f'<domain by="name">{d}</domain>'

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                sortBy="name"
                                types="distributionlists,dynamicgroups">
            {domain_query}
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        # Debug logging to see actual response
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(f"SearchDirectoryRequest XML response:\n{ET.tostring(root, encoding='unicode')}")

        ns = {'zimbra': 'urn:zimbraAdmin'}

        # Query both static DLs (<dl>) and dynamic groups (<dynamicGroup>)
        dl_elems = root.findall('.//zimbra:dl', ns)
        dynamic_elems = root.findall('.//zimbra:dynamicGroup', ns)

        # Combine both types
        all_elems = list(dl_elems) + list(dynamic_elems)

        logger.debug(f"Found {len(dl_elems)} static DLs and {len(dynamic_elems)} dynamic groups")

        distribution_lists = []
        for dl_elem in all_elems:
            attrs = parse_attributes(dl_elem)
            dl_name = dl_elem.get('name')

            # Determine if this is a dynamic group
            # Dynamic groups have memberURL attribute (LDAP query for members)
            # Static DLs have static member list
            is_dynamic = (
                dl_elem.tag.endswith('dynamicGroup') or
                dl_elem.get('dynamic', 'false') in ('true', '1') or
                'memberURL' in attrs or
                'zimbraMemberURL' in attrs
            )

            # Get member count if requested (requires additional API call per DL)
            member_count = None
            if include_member_count and dl_name:
                try:
                    # Query this DL/dynamic group to get member count
                    dl_soap = f"""
                    <GetDistributionListRequest xmlns="urn:zimbraAdmin">
                        <dl by="name">{dl_name}</dl>
                    </GetDistributionListRequest>
                    """
                    dl_root = query_zimbra_api(dl_soap, enable_cache=False)
                    parse_zimbra_response(dl_root)

                    # Look for both <dl> and <dynamicGroup> elements
                    dl_detail = dl_root.find('.//zimbra:dl', ns)
                    if dl_detail is None:
                        dl_detail = dl_root.find('.//zimbra:dynamicGroup', ns)

                    if dl_detail is not None:
                        # Get total attribute from DL/dynamicGroup element
                        member_count = int(dl_detail.get('total', '0'))
                        logger.debug(f"{'Dynamic group' if is_dynamic else 'DL'} {dl_name} has {member_count} members")
                except Exception as e:
                    logger.warning(f"Failed to get member count for {dl_name}: {e}")
                    member_count = None

            dl_info = {
                "id": dl_elem.get('id'),
                "name": dl_name,
                "displayName": attrs.get('displayName', ''),
                "dynamic": is_dynamic,
                "description": attrs.get('description', ''),
                "memberCount": member_count
            }
            distribution_lists.append(dl_info)

        # Parse pagination information from SearchDirectoryResponse
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')

        returned_count = len(distribution_lists)
        has_more = False
        total_matches = returned_count  # Default fallback

        if search_response is not None:
            # Check for searchTotal attribute (most accurate)
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))

            # Check for 'more' attribute (indicates if there are more results)
            has_more = search_response.get('more') == '1'

            # If we have 'more' flag but no searchTotal
            if not search_response.get('searchTotal'):
                if has_more:
                    total_matches = offset + returned_count + 1
                    logger.warning(f"SearchDirectoryResponse missing searchTotal attribute, estimating total_matches as {total_matches}+")
                else:
                    total_matches = offset + returned_count

        # Create display message for user clarity
        display_msg = create_pagination_message(returned_count, total_matches, has_more, "distribution lists")

        return tool_response({
            "status": "success",
            "display_message": display_msg,
            "filters": {
                "domain": domain
            },
            "pagination": {
                "offset": offset,
                "page_size": limit,
                "returned_count": returned_count,
                "total_matches": total_matches,
                "has_more": has_more,
                "next_offset": offset + returned_count if has_more else None
            },
            "distribution_lists": distribution_lists
        })

    except Exception as e:
        logger.error(f"Failed to get all distribution lists: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get all distribution lists: {str(e)}"
        })

# ------------------- System Status -------------------

@admin_only_tool()
def getServerList(attrs: str = "minimal") -> str:
    """List all Zimbra servers in the deployment with configurable detail level.

    Args:
        attrs: Detail level. Values: "minimal" (id+name only, recommended), "essential" (adds services+version), "full" (all attributes, may overflow). Default: "minimal".
    """
    logger.info("Getting server list")

    try:
        soap_body = """
        <GetAllServersRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {
            'soap': 'http://www.w3.org/2003/05/soap-envelope',
            'zimbra': 'urn:zimbraAdmin'
        }

        response_elem = root.find('.//zimbra:GetAllServersResponse', ns)
        if response_elem is None:
            response_elem = root.find('.//{urn:zimbraAdmin}GetAllServersResponse')

        if response_elem is not None:
            server_elems = response_elem.findall('zimbra:server', ns)
            if not server_elems:
                server_elems = response_elem.findall('{urn:zimbraAdmin}server')
        else:
            server_elems = root.findall('.//zimbra:server', ns)
            if not server_elems:
                server_elems = root.findall('.//{urn:zimbraAdmin}server')

        logger.debug(f"Found {len(server_elems)} servers")

        # Define essential attributes (minimal set for essential mode)
        ESSENTIAL_ATTRS = [
            'zimbraServiceEnabled',
            'zimbraServerVersion',
            'cn'
        ]

        servers = []
        for server_elem in server_elems:
            server_id = server_elem.get('id')
            server_name = server_elem.get('name')

            logger.debug(f"Processing server: {server_name} (ID: {server_id})")

            server_info = {
                "id": server_id,
                "name": server_name
            }

            # Add attributes based on mode
            if attrs == "minimal":
                # Minimal mode: Only id and name, no attributes at all
                pass  # server_info already has id and name only

            elif attrs == "essential":
                # Essential mode: Parse and return only essential attributes
                all_attributes = parse_attributes(server_elem)
                attributes = {
                    key: all_attributes[key]
                    for key in ESSENTIAL_ATTRS
                    if key in all_attributes
                }
                server_info["attributes"] = attributes

            elif attrs == "full":
                # Full mode: Return all attributes (may cause overflow!)
                all_attributes = parse_attributes(server_elem)
                server_info["attributes"] = all_attributes

            else:
                # Invalid mode, default to minimal
                logger.warning(f"Invalid attrs mode '{attrs}', using minimal")

            servers.append(server_info)

        if not servers:
            logger.warning("No servers found in response")

        # Create display message based on mode
        if attrs == "minimal":
            mode_desc = "names only"
        elif attrs == "essential":
            mode_desc = "essential attributes"
        elif attrs == "full":
            mode_desc = "full attributes"
        else:
            mode_desc = "names only"
            attrs = "minimal"  # Normalize invalid mode

        display_msg = f"Found {len(servers)} servers ({mode_desc})"

        return tool_response({
            "status": "success",
            "servers": servers,
            "count": len(servers),
            "display_message": display_msg,
            "mode": attrs
        })

    except Exception as e:
        logger.error(f"Failed to get server list: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get server list: {str(e)}"
        })

@admin_only_tool()
def getServerStatus(server_name: Optional[str] = None, summary: bool = True) -> str:
    """Get real-time service health status (running/stopped) for Zimbra servers.

    Args:
        server_name: Server hostname. Example: "mail.example.com". Default: all servers.
        summary: Compact output showing only problem services + counts. Set false for full detail. Default: true.
    """
    logger.info(f"Getting server status for {server_name or 'all servers'}")

    def parse_server_status(root: ET.Element, expected_server: str = None) -> List[Dict[str, Any]]:
        """Parse server status from XML response

        Zimbra GetServiceStatusResponse format:
        <status server="mail.example.com" t="1234567890" service="mailbox">1</status>

        Where:
        - server attribute: server hostname
        - service attribute: service name
        - text content: "1" = running, "0" = stopped
        - t attribute: timestamp
        """

        # Debug: Log the raw XML response
        xml_string = ET.tostring(root, encoding='unicode')
        logger.debug(f"Raw XML response (first 1500 chars): {xml_string[:1500]}")

        def normalize_status(value: str) -> str:
            """Convert numeric status codes to text"""
            if not value:
                return "unknown"

            value_stripped = value.strip()

            # Zimbra numeric status codes (confirmed from actual API response):
            # 1 = running
            # 0 = stopped
            if value_stripped == "1":
                return "running"
            elif value_stripped == "0":
                return "stopped"

            # Handle text formats (case-insensitive)
            value_lower = value_stripped.lower()
            if value_lower in ["running", "started", "up", "active"]:
                return "running"
            elif value_lower in ["stopped", "down", "inactive"]:
                return "stopped"

            # Return original value if not recognized
            return value_stripped

        # Parse the actual Zimbra response format
        # Format: <status server="X" service="Y" t="Z">1</status>
        status_elems = root.findall('.//{urn:zimbraAdmin}status')

        logger.debug(f"Found {len(status_elems)} status elements")

        if not status_elems:
            logger.warning("No status elements found in response")
            return []

        # Group services by server
        servers_dict = {}

        for status_elem in status_elems:
            server_name = status_elem.get('server', expected_server or 'unknown')
            service_name = status_elem.get('service', 'unknown')
            timestamp = status_elem.get('t')
            status_value = status_elem.text or 'unknown'

            # Convert timestamp to datetime if present
            time_value = None
            if timestamp:
                try:
                    from datetime import datetime
                    time_value = datetime.fromtimestamp(int(timestamp)).isoformat()
                except:
                    time_value = timestamp

            # Normalize status value
            normalized_status = normalize_status(status_value)

            logger.debug(f"Parsed: server={server_name}, service={service_name}, "
                        f"raw_status={status_value}, normalized={normalized_status}")

            # Add to server's services list
            if server_name not in servers_dict:
                servers_dict[server_name] = []

            servers_dict[server_name].append({
                "name": service_name,
                "status": normalized_status,
                "time": time_value
            })

        # Convert dict to list format
        servers_status = []
        for server_name, services in servers_dict.items():
            servers_status.append({
                "server": server_name,
                "services": services,
                "service_count": len(services)
            })

        return servers_status

    def summarize_servers(servers_list):
        """Compact server status: only show problem services + counts."""
        summarized = []
        for srv in servers_list:
            services = srv.get("services", [])
            service_count = len(services)
            running_count = sum(1 for s in services if s.get("status") == "running")
            problem_services = [s for s in services if s.get("status") != "running"]
            entry = {
                "server": srv.get("server", "unknown"),
                "health": "healthy" if not problem_services else "degraded",
                "service_count": service_count,
                "running_count": running_count,
            }
            if problem_services:
                entry["problem_services"] = [{"name": s["name"], "status": s["status"]} for s in problem_services]
            if srv.get("error"):
                entry["error"] = srv["error"]
            summarized.append(entry)
        return summarized

    try:
        if not server_name:
            # Query all servers
            servers_list_result = getServerList()
            servers_list_data = json.loads(servers_list_result)

            if servers_list_data.get('status') != 'success':
                return servers_list_result

            all_servers_status = []
            for server in servers_list_data.get('servers', []):
                server_hostname = server.get('name')
                if not server_hostname:
                    continue

                # Try multiple SOAP request formats
                soap_formats = [
                    f'<GetServiceStatusRequest xmlns="urn:zimbraAdmin"/>',  # No server specified
                    f'<GetServiceStatusRequest xmlns="urn:zimbraAdmin"><hostname>{server_hostname}</hostname></GetServiceStatusRequest>',
                ]

                server_status_found = False
                for soap_body in soap_formats:
                    try:
                        logger.debug(f"Trying SOAP format for {server_hostname}: {soap_body[:100]}")
                        root = query_zimbra_api(soap_body, enable_cache=False)
                        parse_zimbra_response(root)

                        servers_status = parse_server_status(root, server_hostname)

                        if servers_status:
                            all_servers_status.extend(servers_status)
                            server_status_found = True
                            logger.debug(f"Successfully got status for {server_hostname}")
                            break
                    except Exception as format_error:
                        logger.debug(f"SOAP format failed for {server_hostname}: {format_error}")
                        continue

                if not server_status_found:
                    logger.warning(f"Could not get status for {server_hostname}")
                    all_servers_status.append({
                        "server": server_hostname,
                        "error": "Could not retrieve service status",
                        "services": []
                    })

            output_servers = summarize_servers(all_servers_status) if summary else all_servers_status
            return tool_response({
                "status": "success",
                "total_servers": len(output_servers),
                "servers": output_servers
            })

        else:
            # Query specific server - try multiple formats
            soap_formats = [
                f'<GetServiceStatusRequest xmlns="urn:zimbraAdmin"/>',  # Format 1: No server (gets all)
                f'<GetServiceStatusRequest xmlns="urn:zimbraAdmin"><hostname>{server_name}</hostname></GetServiceStatusRequest>',  # Format 2: hostname
            ]

            last_error = None
            for i, soap_body in enumerate(soap_formats):
                try:
                    logger.debug(f"Attempting SOAP format {i+1} for {server_name}")
                    root = query_zimbra_api(soap_body, enable_cache=False)
                    parse_zimbra_response(root)

                    servers_status = parse_server_status(root, server_name)

                    if servers_status:
                        logger.info(f"Successfully retrieved status for {server_name} using format {i+1}")
                        output_servers = summarize_servers(servers_status) if summary else servers_status
                        return tool_response({
                            "status": "success",
                            "servers": output_servers
                        })
                    else:
                        logger.debug(f"Format {i+1} returned no servers")

                except Exception as e:
                    last_error = str(e)
                    logger.debug(f"Format {i+1} failed: {e}")
                    continue

            # If all formats failed
            logger.error(f"All SOAP formats failed for {server_name}")
            return tool_response({
                "status": "error",
                "message": f"Could not retrieve service status for {server_name}",
                "last_error": last_error,
                "hint": "The server exists but service status could not be retrieved. This may be a permissions issue or API compatibility issue."
            })

    except Exception as e:
        logger.error(f"Failed to get server status: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        return tool_response({
            "status": "error",
            "message": f"Failed to get server status: {str(e)}"
        })

# ------------------- Domain & COS -------------------

@admin_only_tool()
def getDomainList(limit: int = 50,
                  offset: int = 0,
                  include_attrs: bool = False) -> str:
    """List all email domains configured in Zimbra with pagination.

    Args:
        limit: Max results per page. Default: 50. Recommended: 20-50 with attrs, 100-200 without.
        offset: Starting position for pagination. Default: 0.
        include_attrs: Include full domain attributes. Default: false (names only, recommended).
    """
    logger.info(f"Getting domain list: limit={limit}, offset={offset}, include_attrs={include_attrs}")

    try:
        # Validate limit
        if limit > 1000:
            limit = 1000
            logger.warning(f"Limit exceeds maximum (1000), using 1000")

        soap_body = """
        <GetAllDomainsRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        domain_elems = root.findall('.//zimbra:domain', ns)

        # Get total count
        total_domains = len(domain_elems)

        # Apply pagination
        paginated_elems = domain_elems[offset:offset + limit]
        returned_count = len(paginated_elems)

        domains = []
        for domain_elem in paginated_elems:
            if include_attrs:
                # Include full attributes
                domain_info = {
                    "id": domain_elem.get('id'),
                    "name": domain_elem.get('name'),
                    "attributes": parse_attributes(domain_elem)
                }
            else:
                # Names and IDs only (RECOMMENDED)
                domain_info = {
                    "id": domain_elem.get('id'),
                    "name": domain_elem.get('name')
                }
            domains.append(domain_info)

        # Calculate pagination info
        has_more = (offset + returned_count) < total_domains
        next_offset = offset + returned_count if has_more else None

        # Create display message
        mode = "with full attributes" if include_attrs else "names only"
        if has_more:
            display_msg = f"Showing domains {offset + 1}-{offset + returned_count} ({mode}), {total_domains} total, more available"
        else:
            display_msg = f"Showing {returned_count} domains ({mode}), {total_domains} total"

        return tool_response({
            "status": "success",
            "domains": domains,
            "pagination": {
                "offset": offset,
                "limit": limit,
                "returned_count": returned_count,
                "total_domains": total_domains,
                "has_more": has_more,
                "next_offset": next_offset
            },
            "display_message": display_msg
        })

    except Exception as e:
        logger.error(f"Failed to get domain list: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get domain list: {str(e)}"
        })

@admin_only_tool()
def getDomainInfo(domain_name: str) -> str:
    """Get detailed configuration and all attributes for a specific domain.

    Args:
        domain_name: Domain name. Example: "example.com". Case-insensitive.
    """
    logger.info(f"Getting domain info for {domain_name}")

    try:
        soap_body = f"""
        <GetDomainRequest xmlns="urn:zimbraAdmin">
            <domain by="name">{domain_name}</domain>
        </GetDomainRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        domain_elem = root.find('.//zimbra:domain', ns)

        if domain_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Domain not found: {domain_name}"
            })

        domain_info = {
            "id": domain_elem.get('id'),
            "name": domain_elem.get('name'),
            "attributes": parse_attributes(domain_elem)
        }

        return tool_response({
            "status": "success",
            "domain": domain_info
        })

    except Exception as e:
        logger.error(f"Failed to get domain info: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get domain info: {str(e)}"
        })

@admin_only_tool()
def getCOSList(limit: int = 20,
               offset: int = 0,
               include_attrs: bool = False) -> str:
    """List all Class of Service (COS) definitions with pagination.

    Args:
        limit: Max results per page. Default: 20. Max: 100.
        offset: Starting position for pagination. Default: 0.
        include_attrs: Include full COS attributes. Default: false (names only, recommended).
    """
    logger.info(f"Getting COS list: limit={limit}, offset={offset}, include_attrs={include_attrs}")

    try:
        # Validate limit
        if limit > 100:
            limit = 100
            logger.warning(f"Limit exceeds maximum (100), using 100")

        soap_body = """
        <GetAllCosRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        cos_elems = root.findall('.//zimbra:cos', ns)

        # Get total count
        total_cos = len(cos_elems)

        # Apply pagination
        paginated_elems = cos_elems[offset:offset + limit]
        returned_count = len(paginated_elems)

        cos_list = []
        for cos_elem in paginated_elems:
            if include_attrs:
                # Include full attributes
                cos_info = {
                    "id": cos_elem.get('id'),
                    "name": cos_elem.get('name'),
                    "attributes": parse_attributes(cos_elem)
                }
            else:
                # Names and IDs only (RECOMMENDED)
                cos_info = {
                    "id": cos_elem.get('id'),
                    "name": cos_elem.get('name')
                }
            cos_list.append(cos_info)

        # Calculate pagination info
        has_more = (offset + returned_count) < total_cos
        next_offset = offset + returned_count if has_more else None

        # Create display message
        mode = "with full attributes" if include_attrs else "names only"
        if has_more:
            display_msg = f"Showing COS {offset + 1}-{offset + returned_count} ({mode}), {total_cos} total, more available"
        else:
            display_msg = f"Showing {returned_count} COS ({mode}), {total_cos} total"

        return tool_response({
            "status": "success",
            "cos_list": cos_list,
            "pagination": {
                "offset": offset,
                "limit": limit,
                "returned_count": returned_count,
                "total_cos": total_cos,
                "has_more": has_more,
                "next_offset": next_offset
            },
            "display_message": display_msg
        })

    except Exception as e:
        logger.error(f"Failed to get COS list: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get COS list: {str(e)}"
        })

@admin_only_tool()
def getCOSInfo(cos_name: str,
               attr_filter: Optional[str] = None,
               limit: int = 0,
               offset: int = 0) -> str:
    """Get detailed COS settings with optional regex attribute filtering.

    Args:
        cos_name: COS name. Example: "default", "premium". Case-sensitive.
        attr_filter: Regex to filter attributes. Example: "password", "quota|limit", ".*" (all). Default: common attributes only.
        limit: Max attributes to return. Default: 0 (unlimited).
        offset: Starting position in attribute list. Default: 0.
    """
    logger.info(f"Getting COS info for '{cos_name}' with filter: {attr_filter or 'common-only'}")

    # Define commonly-used attributes to return when no filter is specified
    COMMON_ATTRIBUTES = [
        # Identity
        'zimbraId', 'cn', 'description',
        # Quota
        'zimbraMailQuota', 'zimbraAttachmentMaxSize', 'zimbraFileUploadMaxSize',
        # Password policy
        'zimbraPasswordMinLength', 'zimbraPasswordMaxLength',
        'zimbraPasswordMinUpperCaseChars', 'zimbraPasswordMinLowerCaseChars',
        'zimbraPasswordMinPunctuationChars', 'zimbraPasswordMinNumericChars',
        'zimbraPasswordMinAge', 'zimbraPasswordMaxAge',
        'zimbraPasswordEnforceHistory', 'zimbraPasswordLocked',
        # Mail features
        'zimbraFeatureMailEnabled', 'zimbraFeatureIMAPEnabled',
        'zimbraFeaturePOP3Enabled', 'zimbraFeatureWebClientEnabled',
        'zimbraFeatureMobileSyncEnabled', 'zimbraFeatureCalendarEnabled',
        # Limits
        'zimbraMailMessageLifetime', 'zimbraMailTrashLifetime',
        'zimbraMailSpamLifetime', 'zimbraMailItemsPerPage',
        # Other important
        'zimbraMailHost', 'zimbraMailTransport', 'zimbraMailStatus'
    ]

    try:
        # Query COS by name
        soap_body = f"""
        <GetCosRequest xmlns="urn:zimbraAdmin">
            <cos by="name">{cos_name}</cos>
        </GetCosRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        cos_elem = root.find('.//zimbra:cos', ns)

        if cos_elem is None:
            return tool_response({
                "status": "error",
                "message": f"COS '{cos_name}' not found"
            })

        cos_id = cos_elem.get('id')
        cos_name_result = cos_elem.get('name')

        # Parse all attributes
        all_attributes = parse_attributes(cos_elem)
        total_attrs = len(all_attributes)

        # Determine mode and select attributes
        if attr_filter:
            import re
            try:
                pattern = re.compile(attr_filter, re.IGNORECASE)
                selected_attrs = {
                    key: value
                    for key, value in all_attributes.items()
                    if pattern.search(key)
                }
                mode = "filtered"
                filter_pattern = attr_filter

            except re.error as e:
                return tool_response({
                    "status": "error",
                    "message": f"Invalid regex pattern '{attr_filter}': {str(e)}"
                })
        else:
            # No filter - return only common attributes to prevent overflow
            selected_attrs = {
                key: all_attributes[key]
                for key in COMMON_ATTRIBUTES
                if key in all_attributes
            }
            mode = "common"
            filter_pattern = None

        # Apply pagination to selected attributes
        matched_count = len(selected_attrs)

        # Sort attributes alphabetically for consistent pagination
        sorted_keys = sorted(selected_attrs.keys())

        # Apply offset and limit
        if limit > 0:
            paginated_keys = sorted_keys[offset:offset + limit]
        else:
            # limit = 0 means unlimited
            paginated_keys = sorted_keys[offset:]

        paginated_attrs = {key: selected_attrs[key] for key in paginated_keys}
        returned_count = len(paginated_attrs)

        # Create display message
        has_more = (offset + returned_count) < matched_count
        display_msg = create_pagination_message(returned_count, matched_count, has_more, "attributes")

        # Build result
        result = {
            "status": "success",
            "cos_id": cos_id,
            "cos_name": cos_name_result,
            "mode": mode,
            "total_attributes": total_attrs,
            "matched_attributes": matched_count,
            "returned_attributes": returned_count,
            "attributes": paginated_attrs,
            "display_message": display_msg
        }

        # Add filter pattern if used
        if filter_pattern:
            result["filter_pattern"] = filter_pattern

            # Add warning if using ".*" pattern without limit
            if filter_pattern in [".*", ".+", ".*.*"] and limit == 0:
                result["warning"] = "Returning ALL attributes - this may cause context overflow! Consider using limit parameter."
        else:
            # Add suggestions for common mode
            result["note"] = "Showing commonly-used attributes only. Use attr_filter to get specific settings."
            result["suggestions"] = {
                "password_settings": "attr_filter='password'",
                "quota_settings": "attr_filter='quota|limit'",
                "mail_features": "attr_filter='feature.*mail|mail.*feature'",
                "all_attributes": "attr_filter='.*', limit=50 (get first 50 of all attributes)"
            }

        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to get COS info: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get COS info: {str(e)}"
        })

# ------------------- Mail Queue -------------------

@admin_only_tool()
def getQueueStat(server_name: str) -> str:
    """Get mail queue message counts (deferred, active, incoming, corrupt, hold) for an MTA server.

    Args:
        server_name: MTA server hostname. Example: "mail.example.com".
    """
    logger.info(f"Getting queue stats for {server_name}")

    try:
        soap_body = f"""
        <GetMailQueueInfoRequest xmlns="urn:zimbraAdmin">
            <server name="{server_name}"/>
        </GetMailQueueInfoRequest>
        """

        root = query_zimbra_api(soap_body, enable_cache=False)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        server_elem = root.find('.//zimbra:server', ns)

        if server_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Queue info not found for server: {server_name}"
            })

        queues = {}
        for queue_elem in server_elem.findall('.//zimbra:queue', ns):
            queue_name = queue_elem.get('name')
            queue_count = int(queue_elem.get('n', 0))
            queues[queue_name] = queue_count

        return tool_response({
            "status": "success",
            "server": server_name,
            "queues": queues,
            "total": sum(queues.values())
        })

    except Exception as e:
        logger.error(f"Failed to get queue stats: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get queue stats: {str(e)}"
        })

@admin_only_tool()
def getQueueList(server_name: str,
                 queue_name: str = "deferred",
                 limit: int = 100,
                 offset: int = 0) -> str:
    """List individual messages in an MTA mail queue (undelivered/pending) with sender, recipients, and failure reasons.

    Args:
        server_name: MTA server hostname. Example: "mail.example.com".
        queue_name: Queue to list. Values: "deferred", "active", "incoming", "corrupt", "hold". Default: "deferred".
        limit: Max results per page. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting queue list for {server_name} queue {queue_name}")

    try:
        soap_body = f"""
        <GetMailQueueRequest xmlns="urn:zimbraAdmin">
            <server name="{server_name}">
                <queue name="{queue_name}" scan="1" wait="5"><query limit="5000" offset="0"/></queue>
            </server>
        </GetMailQueueRequest>
        """

        root = query_zimbra_api(soap_body, enable_cache=False)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        queue_elem = root.find('.//zimbra:queue', ns)

        all_messages = []
        if queue_elem is not None:
            for qi_elem in queue_elem.findall('.//zimbra:qi', ns):
                message_info = {
                    "id": qi_elem.get('id', 'N/A'),
                    "size": int(qi_elem.get('size', 0)),
                    "time": qi_elem.get('time', 'N/A'),
                    "sender": qi_elem.get('from', 'N/A'),
                    "sender_domain": qi_elem.get('fromdomain', 'N/A'),
                    "recipients": []
                }

                for recipient_elem in qi_elem.findall('.//zimbra:recipient', ns):
                    recipient_info = {
                        "address": recipient_elem.get('addr', 'N/A'),
                        "reason": recipient_elem.text or 'N/A'
                    }
                    message_info["recipients"].append(recipient_info)
                if not message_info["recipients"] and qi_elem.get('to'):
                    message_info["recipients"] = [{"address": a.strip(), "reason": qi_elem.get('reason') or 'N/A'}
                                                  for a in qi_elem.get('to').split(',') if a.strip()]

                all_messages.append(message_info)

        # Apply pagination on client side since API doesn't support it directly
        total = len(all_messages)
        start_idx = min(offset, total)
        end_idx = min(offset + limit, total)
        messages = all_messages[start_idx:end_idx]
        returned_count = len(messages)
        has_more = end_idx < total

        return tool_response({
            "status": "success",
            "server": server_name,
            "queue_name": queue_name,
            "pagination": {
                "offset": offset,
                "page_size": limit,
                "returned_count": returned_count,
                "total_messages": total,
                "has_more": has_more,
                "next_offset": offset + returned_count if has_more else None
            },
            "messages": messages
        })

    except Exception as e:
        logger.error(f"Failed to get queue list: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get queue list: {str(e)}"
        })

@admin_only_tool()
def searchMailQueue(server_name: str,
                    search_query: str,
                    queue_name: Optional[str] = None,
                    limit: int = 100) -> str:
    """Search MTA mail queues (undelivered/pending messages) for messages matching sender, recipient, or domain. Not for mailbox content — use searchMail instead.

    Args:
        server_name: MTA server hostname. Example: "mail.example.com".
        search_query: Search text to match against sender/recipient. Example: "user@example.com", "example.com".
        queue_name: Specific queue to search. Values: "deferred", "active", "incoming", "corrupt", "hold". Default: all queues.
        limit: Max results to return. Default: 100.
    """
    logger.info(f"Searching mail queue on {server_name} for: {search_query}")

    try:
        # Determine which queues to search
        if queue_name:
            queues_to_search = [queue_name]
        else:
            queues_to_search = ["deferred", "active", "incoming", "corrupt", "hold"]

        ns = {'zimbra': 'urn:zimbraAdmin'}
        all_messages = []
        queue_errors = []

        for q_name in queues_to_search:
            try:
                soap_body = f"""
                <GetMailQueueRequest xmlns="urn:zimbraAdmin">
                    <server name="{server_name}">
                        <queue name="{q_name}" scan="1" wait="5"><query limit="5000" offset="0"/></queue>
                    </server>
                </GetMailQueueRequest>
                """

                root = query_zimbra_api(soap_body, enable_cache=False)
                parse_zimbra_response(root)

                # Parse all messages from this queue
                for qi_elem in root.findall('.//zimbra:qi', ns):
                    message_info = {
                        "queue_id": qi_elem.get('id', 'N/A'),
                        "queue_name": q_name,
                        "size_bytes": int(qi_elem.get('size', 0)),
                        "time_in_queue": qi_elem.get('time', 'N/A'),
                        "sender": qi_elem.get('from', 'N/A'),
                        "sender_domain": qi_elem.get('fromdomain', 'N/A'),
                        "recipients": []
                    }

                    for recipient_elem in qi_elem.findall('.//zimbra:recipient', ns):
                        message_info["recipients"].append({
                            "address": recipient_elem.get('addr', 'N/A'),
                            "error": recipient_elem.text or 'N/A'
                        })
                    if not message_info["recipients"] and qi_elem.get('to'):
                        message_info["recipients"] = [{"address": a.strip(), "error": qi_elem.get('reason') or 'N/A'}
                                                      for a in qi_elem.get('to').split(',') if a.strip()]

                    all_messages.append(message_info)

            except Exception as q_error:
                logger.warning(f"Failed to query queue '{q_name}': {q_error}")
                queue_errors.append(f"{q_name}: {q_error}")

        # Filter messages on client side based on search query
        matches = []
        search_lower = search_query.lower()
        for msg in all_messages:
            # Check if search query matches sender
            if search_lower in msg['sender'].lower():
                matches.append(msg)
                continue

            # Check if search query matches sender domain
            if search_lower in msg['sender_domain'].lower():
                matches.append(msg)
                continue

            # Check if search query matches any recipient
            for recip in msg['recipients']:
                if search_lower in recip['address'].lower():
                    matches.append(msg)
                    break

        # Apply limit
        matches = matches[:limit]

        if queue_errors and len(queue_errors) == len(queues_to_search):
            return tool_response({"status": "error", "message": "Could not read any queue: " + "; ".join(queue_errors)})

        return tool_response({
            "status": "success",
            "queue_errors": queue_errors or None,
            "server": server_name,
            "search_query": search_query,
            "queue_name": queue_name or "all",
            "queues_searched": queues_to_search,
            "match_count": len(matches),
            "matches": matches
        })

    except Exception as e:
        logger.error(f"Failed to search mail queue: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search mail queue: {str(e)}"
        })

# ------------------- Mail Statistics -------------------

@admin_only_tool()
def getMailboxStats(server_name: Optional[str] = None) -> str:
    """Get aggregate mailbox count and total storage per server for capacity planning.

    Args:
        server_name: Mailbox server hostname. Example: "mail.example.com". Default: all servers.
    """
    logger.info(f"Getting mailbox stats for {server_name or 'all servers'}")

    try:
        if server_name:
            soap_body = f"""
            <GetMailboxStatsRequest xmlns="urn:zimbraAdmin">
                <hostname>{server_name}</hostname>
            </GetMailboxStatsRequest>
            """
        else:
            soap_body = """
            <GetMailboxStatsRequest xmlns="urn:zimbraAdmin"/>
            """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        stats_elems = root.findall('.//zimbra:stats', ns)

        servers_stats = []
        for stats_elem in stats_elems:
            server_stat = {
                "name": stats_elem.get('name') or _mailbox_stats_server(),
                "mailbox_count": int(stats_elem.get('numMboxes', 0)),
                "total_size_bytes": int(stats_elem.get('totalSize', 0))
            }
            servers_stats.append(server_stat)

        result = {
            "status": "success",
            "servers": servers_stats,
            "total_servers": len(servers_stats),
            "note": "Zimbra reports these totals for the mailbox server that answered the admin request."
        }
        if server_name and servers_stats and servers_stats[0]["name"].lower() != server_name.lower():
            result["warning"] = (f"Asked for {server_name}, but the numbers are from {servers_stats[0]['name']}; "
                                 "point the admin URL at the other server to read its totals.")
        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to get mailbox stats: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get mailbox stats: {str(e)}"
        })
@admin_only_tool()
def getQuotaUsage(domain: Optional[str] = None,
                  limit: int = 100,
                  offset: int = 0,
                  sort_by: str = "totalUsed",
                  sort_ascending: bool = False) -> str:
    """Get ranked account quota usage for storage management (FAST, recommended).

    Args:
        domain: Filter by domain. Example: "example.com". Default: all domains.
        limit: Max results per page. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0.
        sort_by: Sort field. Values: "totalUsed", "percentUsed", "quotaLimit". Default: "totalUsed".
        sort_ascending: Sort direction. Default: false (largest first).
    """
    logger.info(f"Getting quota usage: domain={domain or 'all'}, limit={limit}, sort_by={sort_by}")

    try:
        # Build SOAP request
        domain_attr = f'domain="{domain}"' if domain else 'allServers="1"'
        sort_dir = "1" if sort_ascending else "0"

        soap_body = f"""
        <GetQuotaUsageRequest xmlns="urn:zimbraAdmin" {domain_attr}
                             limit="{limit}" offset="{offset}"
                             sortBy="{sort_by}" sortAscending="{sort_dir}"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        accounts = []
        for acc_elem in account_elems:
            used_bytes = int(acc_elem.get('used', 0))
            quota_bytes = int(acc_elem.get('limit', 0))

            # Calculate percentage
            if quota_bytes > 0:
                percentage = round((used_bytes / quota_bytes) * 100, 2)
            else:
                percentage = 0  # Unlimited quota

            accounts.append({
                "email": acc_elem.get('name', 'N/A'),
                "account_id": acc_elem.get('id', 'N/A'),
                "used_bytes": used_bytes,
                "used_mb": round(used_bytes / (1024 * 1024), 2),
                "used_gb": round(used_bytes / (1024 * 1024 * 1024), 3),
                "quota_bytes": quota_bytes,
                "quota_mb": round(quota_bytes / (1024 * 1024), 2) if quota_bytes > 0 else 0,
                "quota_gb": round(quota_bytes / (1024 * 1024 * 1024), 2) if quota_bytes > 0 else 0,
                "percentage_used": percentage
            })

        # Check if there might be more results
        returned_count = len(accounts)
        # GetQuotaUsageRequest returns up to 'limit' accounts
        # If we got exactly 'limit', there might be more
        has_more = returned_count == limit

        # Create display message for user clarity
        display_msg = create_pagination_message(returned_count, returned_count, has_more, "accounts")

        return tool_response({
            "status": "success",
            "display_message": display_msg,
            "domain": domain or "all",
            "sort_by": sort_by,
            "sort_ascending": sort_ascending,
            "limit": limit,
            "offset": offset,
            "total_accounts": returned_count,
            "accounts": accounts
        })

    except Exception as e:
        logger.error(f"Failed to get quota usage: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get quota usage: {str(e)}"
        })

# ------------------- Mail Tracing (jt_zmmsgtrace) -------------------

@_tool()
def jt_zmmsgtrace_search_by_sender(sender: str,
                                    limit: int = 100,
                                    offset: int = 0) -> str:
    """Search mail delivery traces by sender email address. Supports regex.

    Args:
        sender: Sender email or regex pattern. Example: "user@example.com", "^admin@", "@example.com$".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Searching mail traces by sender: {sender}")

    try:
        params = {
            "sender": sender,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search_by_sender")

    except Exception as e:
        logger.error(f"Failed to search by sender: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by sender: {str(e)}"
        })

@_tool()
def jt_zmmsgtrace_search_by_recipient(recipient: str,
                                       limit: int = 100,
                                       offset: int = 0) -> str:
    """Search mail delivery traces by recipient email address. Supports regex.

    Args:
        recipient: Recipient email or regex pattern. Example: "user@example.com", "@example.com$".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Searching mail traces by recipient: {recipient}")

    try:
        params = {
            "recipient": recipient,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search_by_recipient")

    except Exception as e:
        logger.error(f"Failed to search by recipient: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by recipient: {str(e)}"
        })

@_tool()
def jt_zmmsgtrace_search_by_message_id(message_id: str,
                                        limit: int = 100,
                                        offset: int = 0) -> str:
    """Search mail delivery traces by Message-ID header. Supports regex.

    Args:
        message_id: Message-ID or regex pattern. Example: "ABC123@mail.example.com".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Searching mail traces by message ID: {message_id}")

    try:
        params = {
            "message_id": message_id,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search_by_message_id")

    except Exception as e:
        logger.error(f"Failed to search by message ID: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by message ID: {str(e)}"
        })

@_tool()
def jt_zmmsgtrace_search_by_host(srchost: Optional[str] = None,
                                  desthost: Optional[str] = None,
                                  limit: int = 100,
                                  offset: int = 0) -> str:
    """Search mail delivery traces by source or destination host. At least one required.

    Args:
        srchost: Source host or regex. Example: "mail.example.com", "^10\\.".
        desthost: Destination host or regex. Example: "relay.example.com".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Searching mail traces by host (src: {srchost}, dest: {desthost})")

    try:
        if not srchost and not desthost:
            return tool_response({
                "status": "error",
                "message": "At least one of srchost or desthost must be provided"
            })

        params = {
            "srchost": srchost,
            "desthost": desthost,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search_by_host")

    except Exception as e:
        logger.error(f"Failed to search by host: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by host: {str(e)}"
        })

@_tool()
def jt_zmmsgtrace_search_by_time(time_range: str,
                                  sender: Optional[str] = None,
                                  recipient: Optional[str] = None,
                                  limit: int = 100,
                                  offset: int = 0) -> str:
    """Search mail delivery traces within a time range, optionally filtered by sender/recipient.

    Args:
        time_range: Time range. Format: "YYYYMMDD,YYYYMMDD". Example: "20251101,20251130". Open-ended: "20251101," or ",20251130".
        sender: Optional sender filter (regex supported). Example: "user@example.com".
        recipient: Optional recipient filter (regex supported). Example: "@example.com$".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Searching mail traces by time range: {time_range}")

    try:
        params = {
            "time": time_range,
            "sender": sender,
            "recipient": recipient,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search_by_time")

    except Exception as e:
        logger.error(f"Failed to search by time: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by time: {str(e)}"
        })

@_tool()
def jt_zmmsgtrace_search(sender: Optional[str] = None,
                          recipient: Optional[str] = None,
                          message_id: Optional[str] = None,
                          srchost: Optional[str] = None,
                          desthost: Optional[str] = None,
                          time_range: Optional[str] = None,
                          limit: int = 100,
                          offset: int = 0) -> str:
    """Comprehensive mail delivery trace search combining multiple criteria. At least one parameter required.

    Args:
        sender: Sender email or regex. Example: "user@example.com".
        recipient: Recipient email or regex. Example: "@example.com$".
        message_id: Message-ID or regex. Example: "ABC123@mail.example.com".
        srchost: Source host or regex. Example: "mail.example.com".
        desthost: Destination host or regex. Example: "relay.example.com".
        time_range: Time range. Format: "YYYYMMDD,YYYYMMDD". Example: "20251101,20251130".
        limit: Max results. Default: 100.
        offset: Pagination offset. Default: 0.
    """
    logger.info(f"Comprehensive mail trace search")

    try:
        # Validate at least one search parameter is provided
        if not any([sender, recipient, message_id, srchost, desthost, time_range]):
            return tool_response({
                "status": "error",
                "message": "At least one search parameter is required (sender, recipient, message_id, srchost, desthost, or time_range)"
            })

        params = {
            "sender": sender,
            "recipient": recipient,
            "message_id": message_id,
            "srchost": srchost,
            "desthost": desthost,
            "time": time_range,
            "limit": limit,
            "offset": offset
        }

        api_response = query_jt_zmmsgtrace_api(params)
        return format_jt_zmmsgtrace_result(api_response, tool_name="jt_zmmsgtrace_search")

    except Exception as e:
        logger.error(f"Failed comprehensive search: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed comprehensive search: {str(e)}"
        })

# ------------------- Health Check & Utilities -------------------

def _health_check_user_mode() -> str:
    """Simplified health check for user mode: tests auth + mailbox connectivity."""
    try:
        start_time = time.time()

        soap_body = '<GetFolderRequest xmlns="urn:zimbraMail"/>'
        root = _query_user_soap(soap_body)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        latency = time.time() - start_time
        cache_metrics = memory_cache.get_statistics()

        return tool_response({
            "overall_status": "healthy",
            "auth_mode": "user",
            "user_email": zimbra_config.user_email,
            "timestamp": datetime.now().isoformat(),
            "mail_api": {
                "status": "operational",
                "response_time_ms": round(latency * 1000, 2),
                "endpoint": zimbra_config.mail_url
            },
            "cache": cache_metrics,
            "note": "User mode: server-level health data unavailable"
        }, cls=DateTimeJSONEncoder)

    except Exception as error:
        logger.error(f"User mode health check failed: {error}")
        return tool_response({
            "overall_status": "unhealthy",
            "auth_mode": "user",
            "timestamp": datetime.now().isoformat(),
            "error": str(error),
            "mail_api": {
                "status": "unreachable",
                "endpoint": zimbra_config.mail_url
            }
        }, cls=DateTimeJSONEncoder)

@_tool()
def health_check() -> str:
    """Perform comprehensive health check on Zimbra infrastructure including API connectivity and all services."""
    logger.info("Executing comprehensive health check")

    if zimbra_config.auth_mode == "user":
        return _health_check_user_mode()

    # === ADMIN MODE: original code below ===
    try:
        start_time = time.time()

        soap_body = """
        <GetVersionInfoRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body, enable_cache=False)
        parse_zimbra_response(root)

        latency = time.time() - start_time

        ns = {'zimbra': 'urn:zimbraAdmin'}
        info_elem = root.find('.//zimbra:info', ns)
        version = info_elem.get('version') if info_elem is not None else "unknown"

        cache_metrics = memory_cache.get_statistics()

        logger.info("Checking all server services status")

        servers_health = {
            "total_servers": 0,
            "healthy_servers": 0,
            "degraded_servers": 0,
            "total_services": 0,
            "running_services": 0,
            "stopped_services": 0,
            "servers": []
        }

        overall_status = "healthy"

        try:
            server_status_result = getServerStatus(summary=False)
            server_status_data = json.loads(server_status_result)

            logger.debug(f"Server status result: {server_status_data.get('status')}")
            logger.debug(f"Number of servers: {server_status_data.get('total_servers', 0)}")

            if server_status_data.get('status') != 'success':
                logger.warning(f"getServerStatus failed: {server_status_data.get('message', 'Unknown error')}")
                overall_status = "degraded"
        except Exception as e:
            logger.error(f"Failed to get server status: {e}")
            overall_status = "degraded"
            server_status_data = {"status": "error", "servers": []}

        if server_status_data.get('status') == 'success':
            servers_list = server_status_data.get('servers', [])
            servers_health["total_servers"] = len(servers_list)

            logger.info(f"Processing {len(servers_list)} servers for health check")

            for server in servers_list:
                services = server.get('services', [])
                running = 0
                stopped = 0

                for service in services:
                    service_status = service.get('status', 'unknown')
                    if service_status == 'running':
                        running += 1
                    else:
                        stopped += 1

                servers_health["total_services"] += len(services)
                servers_health["running_services"] += running
                servers_health["stopped_services"] += stopped

                server_health = "healthy" if stopped == 0 else "degraded"
                if server_health == "healthy":
                    servers_health["healthy_servers"] += 1
                else:
                    servers_health["degraded_servers"] += 1

                stopped_names = [s["name"] for s in services if s.get("status") != "running"]
                servers_health["servers"].append({
                    "server": server.get('server', 'unknown'),
                    "health": server_health,
                    "total_services": len(services),
                    "running": running,
                    "stopped": stopped,
                    "stopped_service_names": stopped_names
                })

            if servers_health["stopped_services"] > 0:
                critical_services_down = any(
                    name in ['mailboxd', 'mta', 'ldap']
                    for server in servers_health["servers"]
                    for name in server.get('stopped_service_names', [])
                )

                if critical_services_down:
                    overall_status = "unhealthy"
                else:
                    overall_status = "degraded"

        health_report = {
            "overall_status": overall_status,
            "timestamp": datetime.now().isoformat(),
            "admin_api": {
                "status": "operational",
                "response_time_ms": round(latency * 1000, 2),
                "endpoint": zimbra_config.admin_url,
                "version": version
            },
            "servers_health": servers_health,
            "cache": cache_metrics,
            "configuration": {
                "request_timeout": zimbra_config.request_timeout,
                "retry_attempts": zimbra_config.retry_attempts,
                "ssl_verification": zimbra_config.use_ssl
            }
        }

        return tool_response(health_report, cls=DateTimeJSONEncoder)

    except Exception as error:
        logger.error(f"Health check failed: {error}")
        return tool_response({
            "overall_status": "unhealthy",
            "timestamp": datetime.now().isoformat(),
            "error": str(error),
            "admin_api": {
                "status": "unreachable",
                "endpoint": zimbra_config.admin_url
            }
        }, cls=DateTimeJSONEncoder)

@_tool()
def clear_cache() -> str:
    """Clear all cached API responses to force fresh data retrieval."""
    logger.info("Clearing cache")
    memory_cache.invalidate_all()
    return tool_response({
        "status": "success",
        "message": "Cache cleared successfully"
    })

@_tool()
def cache_stats() -> str:
    """Get cache performance statistics including entry counts and TTL configuration."""
    logger.info("Retrieving cache statistics")
    cache_metrics = memory_cache.get_statistics()
    return tool_response({
        "status": "success",
        "cache_statistics": cache_metrics
    })

# ------------------- Rights & Permissions -------------------

def _getGrants_single(target_type: str = "account",
              target_name: Optional[str] = None,
              grantee_type: Optional[str] = None,
              grantee_name: Optional[str] = None) -> str:
    """Get permission grants (ACLs) for access control auditing.

    Args:
        target_type: Resource type. Values: "account", "domain", "dl", "cos", "server", "config", "calresource". Default: "account".
        target_name: Resource name. Example: "user@example.com" (account), "example.com" (domain). Default: all of target_type.
        grantee_type: Grantee type filter. Values: "usr", "grp", "dom", "all", "pub", "guest". Default: none.
        grantee_name: Grantee name filter. Example: "admin@example.com". Default: none.
    """
    logger.info(f"Getting grants for target_type={target_type}, target={target_name}")

    try:
        # Build target specification (target_name is required for a valid target element)
        if target_name:
            target_spec = f'<target type="{target_type}" by="name">{target_name}</target>'
        elif target_type in ("global", "config"):
            target_spec = '<target type="global"/>'
        else:
            target_spec = ""

        # Build grantee specification if provided
        grantee_spec = ""
        if grantee_name:
            grantee_spec = f'<grantee type="{grantee_type or "usr"}" by="name">{grantee_name}</grantee>'
        elif grantee_type:
            grantee_spec = f'<grantee type="{grantee_type}"/>'

        soap_body = f"""
        <GetGrantsRequest xmlns="urn:zimbraAdmin">
            {target_spec}
            {grantee_spec}
        </GetGrantsRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}

        # Try different possible element names (ace or grant)
        grant_elems = root.findall('.//zimbra:ace', ns)
        if not grant_elems:
            grant_elems = root.findall('.//zimbra:grant', ns)

        # Log raw XML for debugging if no grants found
        if not grant_elems:
            logger.warning("No grant/ace elements found in response")
            import xml.etree.ElementTree as ET
            response_xml = ET.tostring(root, encoding='unicode')
            logger.debug(f"Response XML: {response_xml}")

        grants = []
        for grant_elem in grant_elems:
            # Parse target information (may be from request context, not in response)
            target_elem = grant_elem.find('.//zimbra:target', ns)
            if target_elem is not None:
                target_info = {
                    "type": target_elem.get('type'),
                    "id": target_elem.get('id'),
                    "name": target_elem.get('name') or target_elem.text
                }
            else:
                # Try direct attributes (multiple possible names)
                target_info = {
                    "type": grant_elem.get('targetType') or grant_elem.get('tt'),
                    "id": grant_elem.get('targetId'),
                    "name": grant_elem.get('targetName') or grant_elem.get('dn')
                }
                # If still no target info, use from request parameters
                if not any(target_info.values()) and target_name:
                    target_info = {
                        "type": target_type,
                        "id": None,
                        "name": target_name
                    }

            # Parse grantee information (this is usually what's returned)
            grantee_elem = grant_elem.find('.//zimbra:grantee', ns)
            if grantee_elem is not None:
                grantee_info = {
                    "type": grantee_elem.get('type'),
                    "id": grantee_elem.get('id'),
                    "name": grantee_elem.get('name') or grantee_elem.text
                }
            else:
                # Common ACE attribute names: gt (grantee type), d (display name), zid (zimbra id)
                grantee_type = grant_elem.get('granteeType') or grant_elem.get('gt')
                grantee_id = grant_elem.get('granteeId') or grant_elem.get('zid')
                grantee_name = grant_elem.get('granteeName') or grant_elem.get('d')

                grantee_info = {
                    "type": grantee_type,
                    "id": grantee_id,
                    "name": grantee_name
                }

            # Parse right (permission name)
            right_elem = grant_elem.find('.//zimbra:right', ns)
            if right_elem is not None:
                right_value = right_elem.text
            else:
                # Try as direct attribute
                right_value = grant_elem.get('right') or grant_elem.get('perm')

            # Parse deny flag
            deny_attr = grant_elem.get('deny', '0')
            deny_value = deny_attr in ['true', '1', 'TRUE']

            grant_info = {
                "target": target_info,
                "grantee": grantee_info,
                "right": right_value,
                "deny": deny_value
            }

            # Add raw attributes for debugging if parsing seems incomplete
            if not right_value or not any(target_info.values()) or not any(grantee_info.values()):
                grant_info["raw_attributes"] = dict(grant_elem.attrib)
                grant_info["debug_note"] = "Some fields are empty, includes raw attributes for debugging"

            grants.append(grant_info)

        result = {
            "status": "success",
            "grants": grants,
            "count": len(grants),
            "display_message": f"Found {len(grants)} permission grants"
        }

        # Add debug info if no grants found but elements existed
        if len(grants) == 0 and len(grant_elems) > 0:
            result["debug"] = {
                "message": "Found grant elements but unable to parse content, possibly API response format mismatch",
                "element_count": len(grant_elems),
                "suggestion": "Please contact administrator to verify Zimbra version and API format"
            }

        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to get grants: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get grants: {str(e)}"
        })

@admin_only_tool()
def checkRight(target_type: str,
               target_name: str,
               grantee_name: str,
               right: str) -> str:
    """Check if a user has a specific permission on a target resource.

    Args:
        target_type: Resource type. Values: "account", "domain", "dl", "calresource", "cos", "server".
        target_name: Resource name. Example: "user@example.com" (account), "example.com" (domain).
        grantee_name: User or group to check. Example: "admin@example.com".
        right: Permission name to verify. Example: "sendAs", "viewFreeBusy".
    """
    logger.info(f"Checking right '{right}' for {grantee_name} on {target_type}:{target_name}")

    try:
        soap_body = f"""
        <CheckRightRequest xmlns="urn:zimbraAdmin">
            <target type="{target_type}" by="name">{target_name}</target>
            <grantee by="name">{grantee_name}</grantee>
            <right>{right}</right>
        </CheckRightRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        response_elem = root.find('.//zimbra:CheckRightResponse', ns)

        has_right = response_elem.get('allow', '0') == '1' if response_elem is not None else False

        return tool_response({
            "status": "success",
            "has_right": has_right,
            "target": {
                "type": target_type,
                "name": target_name
            },
            "grantee": grantee_name,
            "right": right,
            "display_message": f"{'Has permission' if has_right else 'No permission'}: {grantee_name} {'has' if has_right else 'does not have'} {right} permission on {target_name}"
        })

    except Exception as e:
        logger.error(f"Failed to check right: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to check right: {str(e)}"
        })

# ------------------- Delegation -------------------

@admin_only_tool()
def getDelegates(account: str) -> str:
    """Get email addresses that an account is permitted to send from (delegated sender identities). To find who CAN send as this account, use getGrants with target_name instead.

    Args:
        account: Account email address. Example: "user@example.com".
    """
    logger.info(f"Getting delegates for account: {account}")

    try:
        # Get account information including delegate settings
        soap_body = f"""
        <GetAccountRequest xmlns="urn:zimbraAdmin" applyCos="0">
            <account by="name">{account}</account>
        </GetAccountRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elem = root.find('.//zimbra:account', ns)

        if account_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Account '{account}' not found"
            })

        # Parse zimbraPrefAllowAddressForDelegatedSender attribute
        delegates = []
        for attr_elem in account_elem.findall('.//zimbra:a[@n="zimbraPrefAllowAddressForDelegatedSender"]', ns):
            delegate_email = attr_elem.text
            if delegate_email:
                delegates.append(delegate_email)

        return tool_response({
            "status": "success",
            "account": account,
            "delegates": delegates,
            "count": len(delegates),
            "display_message": f"Account {account} has {len(delegates)} delegates"
        })

    except Exception as e:
        logger.error(f"Failed to get delegates: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get delegates: {str(e)}"
        })


@admin_only_tool()
def getAllDelegations(domain: Optional[str] = None,
                     limit: int = 500,
                     offset: int = 0) -> str:
    """List all accounts with sendAs or sendOnBehalfOf delegation rights in one bulk query.

    Args:
        domain: Filter by domain. Example: "example.com". Default: all domains.
        limit: Max results. Default: 500. Range: 1-2000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting all delegations (domain={domain}, limit={limit}, offset={offset})")

    try:
        domain_query = ""
        if domain:
            domain_query = f'<domain by="name">{domain}</domain>'

        ldap_filter = "(|(zimbraACE=*sendAs*)(zimbraACE=*sendOnBehalfOf*)(zimbraPrefAllowAddressForDelegatedSender=*))"

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="accounts">
            {domain_query}
            <query>{ldap_filter}</query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        grantee_uuids = set()
        accounts_data = []

        for account_elem in account_elems:
            account_name = account_elem.get('name')
            account_id = account_elem.get('id')

            # Parse multi-valued attributes (parse_attributes only keeps last value)
            aces = []
            delegated_senders = []
            for attr_elem in account_elem.findall('.//{urn:zimbraAdmin}a'):
                attr_name = attr_elem.get('n')
                attr_value = attr_elem.text or ''
                if attr_name == 'zimbraACE':
                    aces.append(attr_value)
                elif attr_name == 'zimbraPrefAllowAddressForDelegatedSender':
                    delegated_senders.append(attr_value)

            # Filter ACEs for delegation rights only
            delegations = []
            for ace in aces:
                parts = ace.split()
                if len(parts) >= 3:
                    grantee_id, grantee_type, right = parts[0], parts[1], parts[2]
                    if right in ('sendAs', 'sendOnBehalfOf', 'sendOnBehalfOfDistList'):
                        delegations.append({
                            "grantee_id": grantee_id,
                            "grantee_type": grantee_type,
                            "right": right
                        })
                        grantee_uuids.add(grantee_id)

            if delegations or delegated_senders:
                accounts_data.append({
                    "account": account_name,
                    "account_id": account_id,
                    "aces": delegations,
                    "delegated_senders": delegated_senders
                })

        # Batch resolve grantee UUIDs to names
        uuid_to_name = {}
        if grantee_uuids:
            uuid_list = list(grantee_uuids)
            for i in range(0, len(uuid_list), 50):
                chunk = uuid_list[i:i + 50]
                or_filter = ''.join(f'(zimbraId={uid})' for uid in chunk)
                resolve_filter = f'(|{or_filter})' if len(chunk) > 1 else or_filter

                resolve_soap = f"""
                <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                        limit="{len(chunk)}"
                                        types="accounts,distributionlists">
                    <query>{resolve_filter}</query>
                </SearchDirectoryRequest>
                """
                try:
                    resolve_root = query_zimbra_api(resolve_soap)
                    parse_zimbra_response(resolve_root)
                    for elem in resolve_root.findall('.//{urn:zimbraAdmin}account'):
                        uuid_to_name[elem.get('id')] = elem.get('name')
                    for elem in resolve_root.findall('.//{urn:zimbraAdmin}dl'):
                        uuid_to_name[elem.get('id')] = elem.get('name')
                except Exception as e:
                    logger.warning(f"Failed to resolve grantee UUIDs: {e}")

        # Enrich ACEs with resolved grantee names
        for account_data in accounts_data:
            for ace in account_data["aces"]:
                grantee_id = ace["grantee_id"]
                resolved = uuid_to_name.get(grantee_id)
                if resolved:
                    ace["grantee_name"] = resolved

        # Parse pagination
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')
        has_more = False
        total_matches = len(accounts_data)
        if search_response is not None:
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
            has_more = search_response.get('more') == '1'

        return tool_response({
            "status": "success",
            "accounts": accounts_data,
            "count": len(accounts_data),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "display_message": f"Found {len(accounts_data)} accounts with delegation settings"
                              + (f" (domain: {domain})" if domain else "")
                              + (f" - more results available, use offset={offset + limit}" if has_more else "")
        })

    except Exception as e:
        logger.error(f"Failed to get all delegations: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get all delegations: {str(e)}"
        })

# ------------------- Bulk Audit -------------------

@admin_only_tool()
def getAllForwardings(domain: Optional[str] = None,
                     limit: int = 500,
                     offset: int = 0) -> str:
    """List all accounts with mail forwarding rules configured for security auditing.

    Args:
        domain: Filter by domain. Example: "example.com". Default: all domains.
        limit: Max results. Default: 500. Range: 1-2000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting all forwardings (domain={domain}, limit={limit}, offset={offset})")

    try:
        domain_query = ""
        if domain:
            domain_query = f'<domain by="name">{domain}</domain>'

        ldap_filter = "(|(zimbraMailForwardingAddress=*)(zimbraPrefMailForwardingAddress=*))"

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="accounts">
            {domain_query}
            <query>{ldap_filter}</query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        accounts_data = []
        for account_elem in account_elems:
            account_name = account_elem.get('name')

            # Parse multi-valued forwarding attributes
            admin_forwards = []
            user_forwards = []
            local_delivery_disabled = False

            for attr_elem in account_elem.findall('.//{urn:zimbraAdmin}a'):
                attr_name = attr_elem.get('n')
                attr_value = attr_elem.text or ''
                if attr_name == 'zimbraMailForwardingAddress':
                    admin_forwards.append(attr_value)
                elif attr_name == 'zimbraPrefMailForwardingAddress':
                    user_forwards.append(attr_value)
                elif attr_name == 'zimbraPrefMailLocalDeliveryDisabled' and attr_value.upper() == 'TRUE':
                    local_delivery_disabled = True

            if admin_forwards or user_forwards:
                accounts_data.append({
                    "account": account_name,
                    "admin_forwards": admin_forwards,
                    "user_forwards": user_forwards,
                    "local_delivery_disabled": local_delivery_disabled
                })

        # Parse pagination
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')
        has_more = False
        total_matches = len(accounts_data)
        if search_response is not None:
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
            has_more = search_response.get('more') == '1'

        return tool_response({
            "status": "success",
            "accounts": accounts_data,
            "count": len(accounts_data),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "display_message": f"Found {len(accounts_data)} accounts with forwarding rules"
                              + (f" (domain: {domain})" if domain else "")
                              + (f" - more results available, use offset={offset + limit}" if has_more else "")
        })

    except Exception as e:
        logger.error(f"Failed to get all forwardings: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get all forwardings: {str(e)}"
        })


@admin_only_tool()
def getAllOutOfOffice(domain: Optional[str] = None,
                     limit: int = 500,
                     offset: int = 0) -> str:
    """List all accounts with out-of-office auto-reply currently enabled.

    Args:
        domain: Filter by domain. Example: "example.com". Default: all domains.
        limit: Max results. Default: 500. Range: 1-2000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting all out-of-office accounts (domain={domain}, limit={limit}, offset={offset})")

    try:
        domain_query = ""
        if domain:
            domain_query = f'<domain by="name">{domain}</domain>'

        ldap_filter = "(zimbraPrefOutOfOfficeReplyEnabled=TRUE)"

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="accounts">
            {domain_query}
            <query>{ldap_filter}</query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        accounts_data = []
        for account_elem in account_elems:
            account_name = account_elem.get('name')
            attrs = parse_attributes(account_elem)

            accounts_data.append({
                "account": account_name,
                "from_date": attrs.get('zimbraPrefOutOfOfficeFromDate', ''),
                "until_date": attrs.get('zimbraPrefOutOfOfficeUntilDate', ''),
                "reply_preview": (attrs.get('zimbraPrefOutOfOfficeReply', '') or '')[:200]
            })

        # Parse pagination
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')
        has_more = False
        total_matches = len(accounts_data)
        if search_response is not None:
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
            has_more = search_response.get('more') == '1'

        return tool_response({
            "status": "success",
            "accounts": accounts_data,
            "count": len(accounts_data),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "display_message": f"Found {len(accounts_data)} accounts with out-of-office enabled"
                              + (f" (domain: {domain})" if domain else "")
                              + (f" - more results available, use offset={offset + limit}" if has_more else "")
        })

    except Exception as e:
        logger.error(f"Failed to get out-of-office accounts: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get out-of-office accounts: {str(e)}"
        })


@admin_only_tool()
def getInactiveAccounts(days: int = 90,
                        domain: Optional[str] = None,
                        limit: int = 500,
                        offset: int = 0) -> str:
    """List active accounts that have not logged in for a specified number of days.

    Args:
        days: Inactivity threshold in days. Example: 90. Default: 90.
        domain: Filter by domain. Example: "example.com". Default: all domains.
        limit: Max results. Default: 500. Range: 1-2000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Getting inactive accounts (days={days}, domain={domain}, limit={limit}, offset={offset})")

    try:
        from datetime import datetime, timedelta
        cutoff_dt = datetime.utcnow() - timedelta(days=days)
        cutoff = cutoff_dt.strftime('%Y%m%d%H%M%SZ')

        domain_query = ""
        if domain:
            domain_query = f'<domain by="name">{domain}</domain>'

        # LDAP: active accounts with no login ever OR last login before cutoff
        # CDATA needed because LDAP & and <= break XML parsing
        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="accounts">
            {domain_query}
            <query><![CDATA[(&(zimbraAccountStatus=active)(|(!(zimbraLastLogonTimestamp=*))(zimbraLastLogonTimestamp<={cutoff})))]]></query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        account_elems = root.findall('.//zimbra:account', ns)

        accounts_data = []
        now = datetime.utcnow()

        for account_elem in account_elems:
            account_name = account_elem.get('name')
            attrs = parse_attributes(account_elem)

            last_logon = attrs.get('zimbraLastLogonTimestamp', '')
            days_inactive = None

            if last_logon:
                try:
                    logon_dt = datetime.strptime(last_logon[:14], '%Y%m%d%H%M%S')
                    days_inactive = (now - logon_dt).days
                except (ValueError, IndexError):
                    pass

            accounts_data.append({
                "account": account_name,
                "displayName": attrs.get('displayName', ''),
                "last_logon": last_logon or "never",
                "days_inactive": days_inactive if days_inactive is not None else "never",
                "mailHost": attrs.get('zimbraMailHost', '')
            })

        # Sort: never logged in first, then most inactive
        accounts_data.sort(key=lambda x: float('inf') if x["days_inactive"] == "never" else -x["days_inactive"], reverse=True)

        # Parse pagination
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')
        has_more = False
        total_matches = len(accounts_data)
        if search_response is not None:
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
            has_more = search_response.get('more') == '1'

        return tool_response({
            "status": "success",
            "accounts": accounts_data,
            "count": len(accounts_data),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "threshold_days": days,
            "cutoff_date": cutoff,
            "display_message": f"Found {len(accounts_data)} accounts inactive for {days}+ days"
                              + (f" (domain: {domain})" if domain else "")
                              + (f" - more results available, use offset={offset + limit}" if has_more else "")
        })

    except Exception as e:
        logger.error(f"Failed to get inactive accounts: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get inactive accounts: {str(e)}"
        })


@admin_only_tool()
def searchByAttribute(query: str,
                      domain: Optional[str] = None,
                      search_type: str = "accounts",
                      limit: int = 500,
                      offset: int = 0,
                      extra_attrs: Optional[str] = None) -> str:
    """Search directory using custom LDAP filter to find accounts or groups matching specific attribute conditions.

    Args:
        query: LDAP filter expression. Only values stored on the entry itself match: accounts that inherit a value from their COS are NOT found (the result lists COS matching the filter; use getEffectiveAttr per account). Examples: "(zimbraAccountStatus=locked)", "(|(zimbraAccountStatus=locked)(zimbraAccountStatus=lockout))", "(zimbraMailHost=mail1.example.com)", "(zimbraMailTransport=*relay*)".
        domain: Filter by domain. Example: "example.com". Default: all domains.
        extra_attrs: Comma-separated attribute names to include in results beyond the defaults. Example: "zimbraNotes,zimbraMailQuota,description". Default: none (only common fields returned).
        search_type: Entry type. Values: "accounts", "distributionlists", "aliases", "resources", "all". Default: "accounts".
        limit: Max results. Default: 500. Range: 1-2000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Searching by attribute: query={query}, domain={domain}, type={search_type}, limit={limit}")

    try:
        type_map = {
            "accounts": "accounts",
            "distributionlists": "distributionlists",
            "aliases": "aliases",
            "resources": "resources",
            "all": "accounts,distributionlists,aliases,resources"
        }
        zimbra_types = type_map.get(search_type, "accounts")

        domain_query = ""
        if domain:
            domain_query = f'<domain by="name">{domain}</domain>'

        # CDATA safely passes any LDAP filter characters (& < > etc.)
        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                limit="{limit}"
                                offset="{offset}"
                                types="{zimbra_types}">
            {domain_query}
            <query><![CDATA[{query}]]></query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}

        results = []

        # Parse requested extra attributes
        extra_set = set()
        if extra_attrs:
            extra_set = {a.strip() for a in extra_attrs.split(',') if a.strip()}

        # Parse accounts
        for elem in root.findall('.//zimbra:account', ns):
            attrs = parse_attributes(elem)
            entry = {
                "type": "account",
                "name": elem.get('name'),
                "id": elem.get('id'),
                "displayName": attrs.get('displayName', ''),
                "status": attrs.get('zimbraAccountStatus', ''),
                "mailHost": attrs.get('zimbraMailHost', ''),
                "cosId": attrs.get('zimbraCOSId', '')
            }
            for attr_name in extra_set:
                if attr_name in attrs:
                    entry[attr_name] = attrs[attr_name]
            results.append(entry)

        # Parse distribution lists
        for elem in root.findall('.//zimbra:dl', ns):
            attrs = parse_attributes(elem)
            entry = {
                "type": "distributionlist",
                "name": elem.get('name'),
                "id": elem.get('id'),
                "displayName": attrs.get('displayName', ''),
                "isDynamic": attrs.get('zimbraIsDynamic', 'FALSE')
            }
            for attr_name in extra_set:
                if attr_name in attrs:
                    entry[attr_name] = attrs[attr_name]
            results.append(entry)

        # Parse aliases
        for elem in root.findall('.//zimbra:alias', ns):
            attrs = parse_attributes(elem)
            entry = {
                "type": "alias",
                "name": elem.get('name'),
                "id": elem.get('id'),
                "targetName": attrs.get('zimbraAliasTargetId', '')
            }
            for attr_name in extra_set:
                if attr_name in attrs:
                    entry[attr_name] = attrs[attr_name]
            results.append(entry)

        # Parse pagination
        search_response = root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')
        has_more = False
        total_matches = len(results)
        if search_response is not None:
            if search_response.get('searchTotal'):
                total_matches = int(search_response.get('searchTotal'))
            has_more = search_response.get('more') == '1'

        return tool_response({
            "status": "success",
            "results": results,
            "count": len(results),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "query": query,
            **(_cos_inheritance_check(query) if search_type in ("accounts", "all") else {}),
            "display_message": f"Found {len(results)} results for LDAP filter: {query}"
                              + (f" (domain: {domain})" if domain else "")
                              + (f" - more results available, use offset={offset + limit}" if has_more else "")
        })

    except Exception as e:
        logger.error(f"Failed to search by attribute: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search by attribute: {str(e)}"
        })

# ------------------- Mail Search -------------------

def _get_account_folders(account: str) -> list:
    """Get all folders for an account (flat list). Returns list of dicts with id, name, path, count, unread."""
    soap_body = """
    <GetFolderRequest xmlns="urn:zimbraMail">
        <folder l="1"/>
    </GetFolderRequest>
    """
    root = query_zimbra_mail_api(soap_body, account)
    parse_zimbra_response(root, namespace="urn:zimbraMail")

    ns_mail = 'urn:zimbraMail'
    folders = []

    def walk_folders(parent_elem, parent_path=""):
        for folder_elem in parent_elem.findall(f'{{{ns_mail}}}folder'):
            name = folder_elem.get('name', '')
            folder_id = folder_elem.get('id', '')
            count = folder_elem.get('n', '0')
            unread = folder_elem.get('u', '0')
            view = folder_elem.get('view', '')

            path = f"{parent_path}/{name}" if parent_path else name

            folders.append({
                "id": folder_id,
                "name": name,
                "path": path,
                "count": int(count) if count else 0,
                "unread": int(unread) if unread else 0,
                "view": view,
                "subfolder_count": len(folder_elem.findall(f'{{{ns_mail}}}folder'))
            })
            walk_folders(folder_elem, path)

    # Walk from root
    root_folder = root.find(f'.//{{{ns_mail}}}folder')
    if root_folder is not None:
        walk_folders(root_folder)

    return folders


def _fuzzy_match_folders(folders: list, keyword: str) -> list:
    """Find folders whose name contains the keyword (case-insensitive)."""
    keyword_lower = keyword.lower()
    return [f for f in folders if keyword_lower in f["name"].lower()]


@mail_read_tool()
def listFolders(account: str,
                keyword: Optional[str] = None) -> str:
    """List all mailbox folders for an account, optionally filtered by keyword. Use to discover folder names for searchMail's folder parameter.

    Args:
        account: Account email. Example: "user@example.com".
        keyword: Filter folders by name containing this text (fuzzy). Example: "華電" matches "中華電信". Default: show all folders.
    """
    logger.info(f"Listing folders for account={account}, keyword={keyword}")

    try:
        folders = _get_account_folders(account)

        if keyword:
            matched = _fuzzy_match_folders(folders, keyword)
        else:
            matched = folders

        return tool_response({
            "status": "success",
            "account": account,
            "folders": matched,
            "count": len(matched),
            "total_folders": len(folders),
            "display_message": f"{len(matched)} folders"
                              + (f" matching '{keyword}'" if keyword else "")
                              + f" in {account}"
        })

    except Exception as e:
        logger.error(f"Failed to list folders: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to list folders: {str(e)}"
        })


def _parse_search_date(value: str):
    """Parse a user-supplied search date into a datetime, or None if unparseable.

    Callers previously only accepted YYYY/MM/DD and passed anything else through
    to Zimbra verbatim, which produced a query Zimbra silently matched nothing
    against - an ISO date like 2026-01-01 returned 0 results with no error.
    """
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%Y%m%d"):
        try:
            return datetime.strptime(str(value).strip(), fmt)
        except ValueError:
            continue
    return None


_SUFFIX_LABELS = {"com", "net", "org", "edu", "gov", "co", "ac", "or", "ne", "go", "idv", "biz", "info",
                  "tw", "hk", "cn", "jp", "sg", "my", "uk", "us", "io", "mail", "smtp", "mx", "email"}


def _address_clause(field: str, value: str) -> str:
    """from:/to:/cc: clause. Zimbra indexes whole address tokens, so "example.com" misses
    "user@mail.example.com"; a bare domain also matches on its distinctive label ("example")."""
    value = value.strip()
    if '@' not in value and '.' in value and ' ' not in value:
        labels = [l for l in value.lower().split('.') if l and l not in _SUFFIX_LABELS]
        if labels:
            return f'({field}:{value} OR {field}:{labels[-1]})'
    return f'{field}:({value})'


@mail_read_tool()
def searchMail(account: str,
               query: Optional[str] = None,
               subject: Optional[str] = None,
               sender: Optional[str] = None,
               recipient: Optional[str] = None,
               cc: Optional[str] = None,
               content: Optional[str] = None,
               folder: Optional[str] = None,
               date_from: Optional[str] = None,
               date_to: Optional[str] = None,
               has_attachment: bool = False,
               limit: int = 50,
               offset: int = 0,
               include_subfolders: bool = False,
               attachment_name: Optional[str] = None,
               since: Optional[str] = None,
               include_attachment_names: bool = False) -> str:
    """Search an account's mailbox by subject, sender, recipient, body content, date range, and more.

    Args:
        account: Target account email. Example: "user@example.com".
        query: Raw Zimbra search query (advanced). Example: "subject:meeting from:boss". Combined (AND) with any other filters given.
        subject: Search in subject line; a single word also matches inside longer tokens (e.g. "AB12345" finds "採購單-AB12345-02"). Example: "meeting invitation".
        sender: Search by sender email or domain (From). Example: "boss@example.com", "example.com"
            (a domain also finds subdomain senders such as user@mail.example.com).
        recipient: Search by recipient email (To). Example: "team@example.com".
        cc: Search by CC recipient email. Example: "manager@example.com".
        content: Search in message body text. Example: "quarterly report".
        folder: Limit to folder. Supports fuzzy match — e.g. "華電" matches "中華電信" and "華電聯網". Example: "inbox", "sent", "華電". Default: all folders.
        date_from: Start date inclusive. Accepts YYYY-MM-DD, YYYY/MM/DD, or MM/DD/YYYY. Example: "2025-01-01".
        date_to: End date inclusive. Accepts YYYY-MM-DD, YYYY/MM/DD, or MM/DD/YYYY. Example: "2025-12-31".
        has_attachment: Only messages with attachments. Default: false.
        limit: Max results. Default: 50. Range: 1-500.
        offset: Starting position for pagination. Default: 0.
        include_subfolders: With folder, also search all its subfolders (e.g. folder="inbox" + include_subfolders covers "Inbox/Proxmox 交易/<customer>"). Default: false.
        attachment_name: Attachment file name text. Example: "S00123" or "報價單".
        since: Only mail received at or after this time, "YYYY-MM-DDTHH:MM:SS" (local). Finer than date_from.
        include_attachment_names: Also list attachment file names per message (one extra request per message with attachments, max 30). Default: false.

    Every message carries folder_path and a plain-text snippet.
    """
    logger.info(f"Searching mail for account={account}, subject={subject}, sender={sender}, limit={limit}")

    try:
        # Build search query: raw query AND structured filters
        parts = [f'({query.strip()})'] if query and query.strip() else []
        if subject:
            subj = subject.strip()
            if re.fullmatch(r'[^\s"()]+', subj):
                # Zimbra matches whole tokens: "AB12345" misses "採購單-AB12345-02".
                parts.append(f'(subject:"{subj}" OR subject:*{subj}*)')
            else:
                parts.append(f'subject:("{subj}")')
        if sender:
            parts.append(_address_clause('from', sender))
        if recipient:
            parts.append(_address_clause('to', recipient))
        if cc:
            parts.append(_address_clause('cc', cc))
        if content:
            parts.append(f'content:("{content}")')
        if attachment_name:
            parts.append(f'filename:"{attachment_name.strip()}"')
        if folder and include_subfolders:
            try:
                matched = _fuzzy_match_folders(_get_account_folders(account), folder)
            except Exception:
                matched = []
            paths = [m["path"] for m in matched] or [folder]
            clause = ' OR '.join(f'under:"{p}"' for p in paths)
            parts.append(f'({clause})' if len(paths) > 1 else clause)
        elif folder:
            # Check if it's an exact system folder name
            system_folders = ('inbox', 'sent', 'drafts', 'junk', 'trash')
            if folder.lower() in system_folders:
                parts.append(f'in:"{folder}"')
            else:
                # Fuzzy match against account's folder list
                try:
                    all_folders = _get_account_folders(account)
                    matched = _fuzzy_match_folders(all_folders, folder)
                    if matched:
                        if len(matched) == 1:
                            parts.append(f'in:"{matched[0]["path"]}"')
                        else:
                            or_parts = ' OR '.join(f'in:"{m["path"]}"' for m in matched)
                            parts.append(f'({or_parts})')
                    else:
                        # No match found, use as-is (let Zimbra handle it)
                        parts.append(f'in:"{folder}"')
                except Exception:
                    parts.append(f'in:"{folder}"')
        if date_from:
            # Zimbra after: is exclusive, subtract 1 day to make inclusive
            df = _parse_search_date(date_from)
            if df is None:
                return tool_response({
                    "status": "error",
                    "message": f"Invalid date_from '{date_from}'. "
                               f"Accepted: YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY."
                })
            parts.append(f'after:{(df - timedelta(days=1)).strftime("%Y/%m/%d")}')
        if date_to:
            # Zimbra before: is exclusive, add 1 day to make inclusive
            dt = _parse_search_date(date_to)
            if dt is None:
                return tool_response({
                    "status": "error",
                    "message": f"Invalid date_to '{date_to}'. "
                               f"Accepted: YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY."
                })
            parts.append(f'before:{(dt + timedelta(days=1)).strftime("%Y/%m/%d")}')
        since_ms = None
        if since:
            try:
                since_dt = datetime.strptime(since.replace('T', ' ')[:19], '%Y-%m-%d %H:%M:%S')
            except ValueError:
                return tool_response({"status": "error",
                                      "message": f"Invalid since '{since}'. Use YYYY-MM-DDTHH:MM:SS."})
            since_ms = int(since_dt.timestamp() * 1000)
            parts.append(f'after:{(since_dt - timedelta(days=1)).strftime("%Y/%m/%d")}')
        if has_attachment:
            parts.append('has:attachment')
        search_query = ' '.join(parts) if parts else 'in:inbox'

        soap_body = f"""
        <SearchRequest xmlns="urn:zimbraMail"
                       types="message"
                       sortBy="dateDesc"
                       recip="2"
                       limit="{limit}"
                       offset="{offset}">
            <query><![CDATA[{search_query}]]></query>
        </SearchRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        ns_mail = 'urn:zimbraMail'

        messages = []
        folder_paths = _folder_paths(account)
        for msg_elem in root.findall(f'.//{{{ns_mail}}}m'):
            if since_ms and int(msg_elem.get('d') or 0) < since_ms:
                continue
            msg_id = msg_elem.get('id', '')
            size = msg_elem.get('s', '0')
            date_ms = msg_elem.get('d', '')
            flags = msg_elem.get('f', '')
            conv_id = msg_elem.get('cid', '')

            # Subject
            su_elem = msg_elem.find(f'{{{ns_mail}}}su')
            msg_subject = su_elem.text if su_elem is not None and su_elem.text else ''

            # Fragment (preview)
            fr_elem = msg_elem.find(f'{{{ns_mail}}}fr')
            fragment = fr_elem.text if fr_elem is not None and fr_elem.text else ''

            # Email addresses
            from_addrs = []
            to_addrs = []
            cc_addrs = []
            for e_elem in msg_elem.findall(f'{{{ns_mail}}}e'):
                addr_type = e_elem.get('t', '')
                addr = e_elem.get('a', '')
                display = e_elem.get('p') or e_elem.get('d', '')
                entry = f"{display} <{addr}>" if display else addr
                if addr_type == 'f':
                    from_addrs.append(entry)
                elif addr_type == 't':
                    to_addrs.append(entry)
                elif addr_type == 'c':
                    cc_addrs.append(entry)

            # Convert epoch ms to readable date
            date_str = ''
            if date_ms:
                try:
                    dt = datetime.fromtimestamp(int(date_ms) / 1000)
                    date_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                except (ValueError, OSError):
                    date_str = date_ms

            messages.append({
                "id": msg_id,
                "conversation_id": conv_id,
                # Zimbra gives a lone message (no thread yet) a negative conversation id
                "is_single_message": conv_id.rsplit(':', 1)[-1].startswith('-'),
                "subject": msg_subject,
                "from": from_addrs,
                "to": to_addrs,
                "cc": cc_addrs if cc_addrs else None,
                "date": date_str,
                "fragment": fragment,
                "size_bytes": int(size) if size else 0,
                "unread": 'u' in flags,
                "flagged": 'f' in flags,
                "has_attachment": 'a' in flags,
                "folder_path": folder_paths.get(_folder_num(msg_elem.get('l', '')), ''),
                "snippet": (fragment or '')[:200],
                "replied": 'r' in flags,
                "forwarded": 'w' in flags
            })

        if include_attachment_names:
            for m in [m for m in messages if m["has_attachment"]][:30]:
                try:
                    m["attachment_names"] = [p["filename"] for p in _message_parts(account, m["id"])]
                except Exception as att_err:
                    m["attachment_names_error"] = str(att_err)[:100]

        # Parse pagination from SearchResponse. Zimbra does not report a total match count,
        # so "total" is only given once the last page is reached.
        search_response = root.find(f'.//{{{ns_mail}}}SearchResponse')
        has_more = search_response is not None and search_response.get('more') == '1'
        total_matches = None
        if search_response is not None and search_response.get('total'):
            total_matches = int(search_response.get('total'))
        elif not has_more:
            total_matches = offset + len(messages)

        return tool_response({
            "status": "success",
            "account": account,
            "query_used": search_query,
            "messages": messages,
            "count": len(messages),
            "total": total_matches,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "display_message": (f"Found {total_matches} messages in {account}" if total_matches is not None
                                else f"Showing {len(messages)} messages in {account} (total not known)")
                              + (f" - more results available, use offset={offset + limit}" if has_more else ""),
            "usage_hint": "To read a message, call getMailDetail with the 'id' value from a message above. To get conversation thread, use the 'conversation_id' value."
        })

    except Exception as e:
        logger.error(f"Failed to search mail: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search mail for {account}: {str(e)}"
        })


@mail_read_tool()
def getMailDetail(account: str,
                  msg_id: Optional[str] = None,
                  include_html: bool = False,
                  message_id: Optional[str] = None) -> str:
    """Get full detail of a specific email message including complete headers, body text, and attachment list.

    Args:
        account: Account email address. Example: "user@example.com".
        msg_id: Message ID from searchMail "id" field. Must be non-empty. Example: "894727" or "4ef3bd6d-e227-4986-8993-98443101a169:894727". ("message_id" is accepted too.)
        include_html: Also return the HTML body (body_html). Default false.

    Returns body_text (HTML converted to plain text when the mail has no text part) and
    body_latest (only the newly written part of a reply, quoted history removed).
    """
    msg_id = msg_id or message_id
    logger.info(f"Getting mail detail for account={account}, msg_id={msg_id}")

    if not msg_id or not str(msg_id).strip():
        return tool_response({
            "status": "error",
            "message": "msg_id is required and cannot be empty. Use the 'id' field from searchMail results. Example: call searchMail first, then pass the 'id' value from a message in the results."
        })

    try:
        soap_body = f"""
        <GetMsgRequest xmlns="urn:zimbraMail">
            <m id="{msg_id}" html="1" needExp="1"/>
        </GetMsgRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        ns_mail = 'urn:zimbraMail'
        msg_elem = root.find(f'.//{{{ns_mail}}}m')

        if msg_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Message {msg_id} not found in {account}"
            })

        msg_id_val = msg_elem.get('id', '')
        size = msg_elem.get('s', '0')
        date_ms = msg_elem.get('d', '')
        flags = msg_elem.get('f', '')
        conv_id = msg_elem.get('cid', '')
        folder_id = msg_elem.get('l', '')

        # Subject
        su_elem = msg_elem.find(f'{{{ns_mail}}}su')
        msg_subject = su_elem.text if su_elem is not None and su_elem.text else ''

        # Fragment
        fr_elem = msg_elem.find(f'{{{ns_mail}}}fr')
        fragment = fr_elem.text if fr_elem is not None and fr_elem.text else ''

        # Email addresses
        from_addrs = []
        to_addrs = []
        cc_addrs = []
        bcc_addrs = []
        reply_to = []
        for e_elem in msg_elem.findall(f'{{{ns_mail}}}e'):
            addr_type = e_elem.get('t', '')
            addr = e_elem.get('a', '')
            display = e_elem.get('p') or e_elem.get('d', '')
            entry = {"address": addr, "display": display}
            if addr_type == 'f':
                from_addrs.append(entry)
            elif addr_type == 't':
                to_addrs.append(entry)
            elif addr_type == 'c':
                cc_addrs.append(entry)
            elif addr_type == 'b':
                bcc_addrs.append(entry)
            elif addr_type == 'r':
                reply_to.append(entry)

        # Parse body content from mime parts
        body_text = ''
        attachments = []

        def parse_mime_parts(parent_elem):
            nonlocal body_text
            for mp_elem in parent_elem.findall(f'{{{ns_mail}}}mp'):
                content_type = mp_elem.get('ct', '')
                filename = mp_elem.get('filename', '')
                part_id = mp_elem.get('part', '')
                part_size = mp_elem.get('s', '0')

                # Get body text (prefer text/plain)
                if content_type == 'text/plain' and not body_text:
                    content_elem = mp_elem.find(f'{{{ns_mail}}}content')
                    if content_elem is not None and content_elem.text:
                        body_text = content_elem.text

                # Collect attachments
                if filename:
                    attachments.append({
                        "filename": filename,
                        "content_type": content_type,
                        "size_bytes": int(part_size) if part_size else 0,
                        "part_id": part_id
                    })

                # Recurse into nested mime parts (multipart/*)
                parse_mime_parts(mp_elem)

        parse_mime_parts(msg_elem)

        # html="1" returns the HTML alternative when there is one; keep it and derive text.
        body_html = ''
        for mp_elem in msg_elem.findall(f'.//{{{ns_mail}}}mp'):
            if mp_elem.get('ct') == 'text/html' and not mp_elem.get('filename'):
                content_elem = mp_elem.find(f'{{{ns_mail}}}content')
                if content_elem is not None and content_elem.text:
                    body_html = content_elem.text
                    break
        if not body_text and body_html:
            body_text = _html_to_text(body_html)

        # Convert date
        date_str = ''
        if date_ms:
            try:
                dt = datetime.fromtimestamp(int(date_ms) / 1000)
                date_str = dt.strftime('%Y-%m-%d %H:%M:%S')
            except (ValueError, OSError):
                date_str = date_ms

        # Parse headers
        headers = {}
        for hdr in msg_elem.findall(f'.//{{{ns_mail}}}header'):
            hdr_name = hdr.get('n', '')
            if hdr_name and hdr.text:
                headers[hdr_name] = hdr.text

        return tool_response({
            "status": "success",
            "account": account,
            "message": {
                "id": msg_id_val,
                "conversation_id": conv_id,
                "folder_id": folder_id,
                "subject": msg_subject,
                "from": from_addrs,
                "to": to_addrs,
                "cc": cc_addrs if cc_addrs else None,
                "bcc": bcc_addrs if bcc_addrs else None,
                "reply_to": reply_to if reply_to else None,
                "date": date_str,
                "size_bytes": int(size) if size else 0,
                "unread": 'u' in flags,
                "flagged": 'f' in flags,
                "has_attachment": 'a' in flags,
                "body": body_text[:5000] if body_text else '',
                "body_text": body_text[:20000] if body_text else '',
                "body_latest": _latest_reply(body_text)[:5000] if body_text else '',
                "body_html": (body_html[:60000] if include_html else None),
                "attachments": attachments if attachments else None,
                "headers": headers if headers else None,
                "fragment": fragment
            }
        })

    except Exception as e:
        logger.error(f"Failed to get mail detail: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get mail detail: {str(e)}"
        })


@mail_read_tool()
def getConversation(account: str,
                    conversation_id: str,
                    limit: int = 25) -> str:
    """Get all messages in an email conversation thread. Use conversation_id from searchMail results.

    Args:
        account: Account email. Example: "user@example.com".
        conversation_id: Conversation ID from searchMail "conversation_id" field. Must be non-empty. Example: "-12345".

    reply_state tells who wrote last (last_from_self / last_from_other / last_sender_is_self /
    awaiting_my_reply), counting the account's aliases as "self".
        limit: Max messages to return (keeps newest). Default: 25.
    """
    logger.info(f"Getting conversation: account={account}, conv_id={conversation_id}")

    if not conversation_id or not str(conversation_id).strip():
        return tool_response({
            "status": "error",
            "message": "conversation_id is required and cannot be empty. Use the 'conversation_id' field from searchMail results."
        })

    try:
        soap_body = f"""
        <GetConvRequest xmlns="urn:zimbraMail">
            <c id="{conversation_id}" fetch="all" html="1"/>
        </GetConvRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        ns_mail = 'urn:zimbraMail'

        conv_elem = root.find(f'.//{{{ns_mail}}}c')
        if conv_elem is None:
            return tool_response({
                "status": "error",
                "message": f"Conversation {conversation_id} not found in {account}"
            })

        conv_subject = ''
        su_elem = conv_elem.find(f'{{{ns_mail}}}su')
        if su_elem is not None and su_elem.text:
            conv_subject = su_elem.text

        num_messages = conv_elem.get('n', '0')

        messages = []
        for msg_elem in conv_elem.findall(f'{{{ns_mail}}}m'):
            msg_id = msg_elem.get('id', '')
            size = msg_elem.get('s', '0')
            date_ms = msg_elem.get('d', '')
            flags = msg_elem.get('f', '')
            folder_id = msg_elem.get('l', '')

            # Subject
            msg_su = msg_elem.find(f'{{{ns_mail}}}su')
            msg_subject = msg_su.text if msg_su is not None and msg_su.text else ''

            # Fragment
            fr_elem = msg_elem.find(f'{{{ns_mail}}}fr')
            fragment = fr_elem.text if fr_elem is not None and fr_elem.text else ''

            # Body text from mime parts
            body_text, _html_unused, _atts = _parse_msg_body(msg_elem, ns_mail)

            # Email addresses
            from_addrs = []
            to_addrs = []
            cc_addrs = []
            from_email = ''
            for e_elem in msg_elem.findall(f'{{{ns_mail}}}e'):
                addr_type = e_elem.get('t', '')
                addr = e_elem.get('a', '')
                if addr_type == 'f' and not from_email:
                    from_email = addr.lower()
                display = e_elem.get('p') or e_elem.get('d', '')
                entry = f"{display} <{addr}>" if display else addr
                if addr_type == 'f':
                    from_addrs.append(entry)
                elif addr_type == 't':
                    to_addrs.append(entry)
                elif addr_type == 'c':
                    cc_addrs.append(entry)

            # Date
            date_str = ''
            if date_ms:
                try:
                    dt = datetime.fromtimestamp(int(date_ms) / 1000)
                    date_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                except (ValueError, OSError):
                    date_str = date_ms

            messages.append({
                "id": msg_id,
                "subject": msg_subject,
                "from": from_addrs,
                "to": to_addrs,
                "cc": cc_addrs if cc_addrs else None,
                "date": date_str,
                "body": body_text[:3000] if body_text else fragment,
                "body_latest": _latest_reply(body_text)[:2000] if body_text else fragment,
                "_from_email": from_email,
                "size_bytes": int(size) if size else 0,
                "folder_id": folder_id,
                "unread": 'u' in flags,
                "has_attachment": 'a' in flags
            })

        # Sort by date ascending (oldest first = conversation order)
        messages.sort(key=lambda x: x["date"])

        # Who wrote last: "self" is the account or one of its aliases
        own = _account_addresses(account)
        last_self = next((m for m in reversed(messages) if m["_from_email"] in own), None)
        last_other = next((m for m in reversed(messages) if m["_from_email"] and m["_from_email"] not in own), None)
        for m in messages:
            m["from_self"] = m.pop("_from_email") in own
        reply_state = {
            "last_from_self": {"id": last_self["id"], "date": last_self["date"]} if last_self else None,
            "last_from_other": {"id": last_other["id"], "date": last_other["date"],
                                "from": last_other["from"]} if last_other else None,
            "last_sender_is_self": bool(messages) and messages[-1]["from_self"],
        }
        reply_state["awaiting_my_reply"] = bool(last_other) and (not last_self or last_other["date"] > last_self["date"])

        total_in_thread = len(messages)
        truncated = False
        if limit and total_in_thread > limit:
            messages = messages[-limit:]  # keep newest
            truncated = True

        result = {
            "status": "success",
            "account": account,
            "conversation_id": conversation_id,
            "subject": conv_subject,
            "message_count": int(num_messages) if num_messages else total_in_thread,
            "reply_state": reply_state,
            "messages": messages,
            "display_message": f"Conversation '{conv_subject}' - {len(messages)} messages"
        }
        if truncated:
            result["truncated"] = True
            result["total_in_thread"] = total_in_thread

        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to get conversation: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get conversation: {str(e)}"
        })


_PTST_MAP = {
    "AC": "accepted", "DE": "declined", "TE": "tentative", "NE": "needs-action",
    "DG": "delegated", "CO": "completed", "IN": "in-process", "WE": "waiting",
    "DF": "deferred",
}

_ITEM_STATUS_MAP = {
    "CONF": "confirmed", "CANC": "cancelled", "TENT": "tentative",
    "NEED": "needs-action", "COMP": "completed", "INPR": "in-progress",
    "WAITING": "waiting", "DEFERRED": "deferred",
}

_TASK_STATUS_ALIASES = {
    "needs-action": "NEED", "needsaction": "NEED", "todo": "NEED",
    "in-progress": "INPR", "inprogress": "INPR",
    "completed": "COMP", "done": "COMP",
    "deferred": "DEFERRED", "waiting": "WAITING",
}

_PRIORITY_MAP = {"1": "high", "2": "high", "3": "high",
                 "4": "normal", "5": "normal", "6": "normal",
                 "7": "low", "8": "low", "9": "low"}


def _ms_day(ms) -> Optional[str]:
    """Epoch ms of an all-day task date -> 'YYYY-MM-DD' in local time."""
    if ms in (None, "", "0"):
        return None
    try:
        return datetime.fromtimestamp(int(ms) / 1000).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OSError):
        return None


def _ms_to_iso(ms) -> Optional[str]:
    """Convert Zimbra epoch-milliseconds to a local-time ISO 8601 string with offset."""
    if ms in (None, "", "0"):
        return None
    try:
        return datetime.fromtimestamp(int(ms) / 1000).astimezone().isoformat()
    except (ValueError, TypeError, OSError):
        return None


def _day_bounds_ms(date_from: Optional[str], date_to: Optional[str],
                   default_days: int = 30):
    """Resolve a date range into (start_ms, end_ms, error).

    Defaults to today 00:00 through +default_days, which suits the common
    "what's on this week" question without forcing callers to pass dates.
    """
    if date_from:
        start = _parse_search_date(date_from)
        if start is None:
            return None, None, f"Invalid date_from '{date_from}'. Accepted: YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY."
    else:
        now = datetime.now()
        start = datetime(now.year, now.month, now.day)

    if date_to:
        end = _parse_search_date(date_to)
        if end is None:
            return None, None, f"Invalid date_to '{date_to}'. Accepted: YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY."
    else:
        end = start + timedelta(days=default_days)

    # date_to is inclusive: extend to the end of that day
    end = end + timedelta(days=1)
    return int(start.timestamp() * 1000), int(end.timestamp() * 1000), None


def _folder_num(folder_ref: str) -> str:
    """Zimbra returns folder ids as '<mailbox-uuid>:<n>' for delegated access."""
    return str(folder_ref or "").split(":")[-1]


def _calendar_folders(account: str, view: str) -> list:
    """All folders of a given view ('appointment' or 'task') for an account."""
    return [f for f in _get_account_folders(account) if f.get("view") == view]


def _resolve_folder_clause(account: str, folder: str, view: str):
    """Build an 'inid:' query clause from a folder name (fuzzy) or path.

    Returns (clause, matched_paths).  Falls back to an in:"name" clause when
    nothing matches so Zimbra can still try.
    """
    candidates = _calendar_folders(account, view)
    wanted = folder.strip().lower()

    matched = [f for f in candidates if f["path"].lower() == wanted or f["name"].lower() == wanted]
    if not matched:
        matched = [f for f in candidates if wanted in f["path"].lower() or wanted in f["name"].lower()]

    if not matched:
        return f'in:"{folder}"', []

    ids = [_folder_num(f["id"]) for f in matched]
    clause = f'inid:{ids[0]}' if len(ids) == 1 else "(" + " OR ".join(f"inid:{i}" for i in ids) + ")"
    return clause, [f["path"] for f in matched]


def _all_folders_clause(account: str, view: str) -> str:
    """OR of every folder id of a view.

    Zimbra's SearchRequest returns nothing for types="appointment"/"task" when
    the query is empty - it does not mean "everything". So "all calendars" has
    to be spelled out as an explicit inid: list.
    """
    ids = [_folder_num(f["id"]) for f in _calendar_folders(account, view)]
    if not ids:
        return ""
    if len(ids) == 1:
        return f"inid:{ids[0]}"
    return "(" + " OR ".join(f"inid:{i}" for i in ids) + ")"


def _parse_attendees(comp_elem, ns_mail: str, appt_elem=None) -> list:
    """Attendees plus their reply status.

    The <at ptst=...> value is the status recorded on the invite; when the
    appointment carries a <replies> block that reply is authoritative, so it
    overrides <at>.  Pass appt_elem so both searchCalendar and getAppointment
    report the same status for the same meeting.
    """
    attendees = []
    for at in comp_elem.findall(f'{{{ns_mail}}}at'):
        addr = at.get('a', '')
        attendees.append({
            "email": addr,
            "name": at.get('d', ''),
            "role": at.get('role', ''),
            "rsvp": at.get('rsvp') == '1',
            "status": _PTST_MAP.get(at.get('ptst', ''), at.get('ptst', '')),
        })

    if appt_elem is not None:
        replies = {}
        for reply in appt_elem.iter(f'{{{ns_mail}}}reply'):
            addr = reply.get('at', '')
            if addr:
                replies[addr.lower()] = (
                    _PTST_MAP.get(reply.get('ptst', ''), reply.get('ptst', '')),
                    _ms_to_iso(reply.get('d')),
                )
        for attendee in attendees:
            match = replies.get(attendee["email"].lower())
            if match:
                attendee["status"], attendee["replied_at"] = match

    return attendees


def _parse_recurrence(comp_elem, ns_mail: str) -> Optional[dict]:
    """Flatten a <recur> block into something readable. Returns None if not recurring."""
    recur = comp_elem.find(f'{{{ns_mail}}}recur')
    if recur is None:
        return None

    rules = []
    for rule in recur.iter(f'{{{ns_mail}}}rule'):
        entry = {"freq": rule.get('freq', '')}
        for child in rule:
            tag = child.tag.split('}')[-1]
            if tag == 'interval':
                entry["interval"] = child.get('ival')
            elif tag == 'until':
                entry["until"] = child.get('d')
            elif tag == 'count':
                entry["count"] = child.get('num')
            elif tag == 'byday':
                entry["by_day"] = [w.get('day') for w in child]
            elif tag == 'bymonthday':
                entry["by_month_day"] = child.get('modaylist')
            elif tag == 'bymonth':
                entry["by_month"] = child.get('molist')
        rules.append(entry)

    return {"rules": rules} if rules else {"rules": [], "note": "recurring, rule not expressible"}


@mail_read_tool()
def searchCalendar(account: str,
                   date_from: Optional[str] = None,
                   date_to: Optional[str] = None,
                   folder: Optional[str] = None,
                   query: Optional[str] = None,
                   include_attendees: bool = False,
                   limit: int = 50,
                   offset: int = 0) -> str:
    """Search an account's calendar appointments in a date range. Use for "what meetings do I have", availability checks, and finding when a customer meeting is scheduled.

    Unlike searchMail, the date range and `query` work together - dates are applied as SOAP attributes, not merged into the query string.

    Args:
        account: Target account email. Example: "user@example.com".
        date_from: Range start, inclusive. Accepts YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY. Default: today.
        date_to: Range end, inclusive. Same formats. Default: date_from + 30 days.
        folder: Limit to one calendar. Fuzzy match on name or path. Example: "Calendar", "Sylvia". Default: all calendars.
        query: Extra Zimbra search terms matched against subject, location and attendees. Example: "上銀". Default: no term filter.
        include_attendees: Fetch the full attendee list and reply status for each result. Costs one extra request per appointment, so it is capped at 20 results. Default: false.
        limit: Max results. Default: 50. Range: 1-500.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Searching calendar for account={account}, {date_from}..{date_to}, folder={folder}, query={query}")

    try:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))

        start_ms, end_ms, err = _day_bounds_ms(date_from, date_to)
        if err:
            return tool_response({"status": "error", "message": err})

        parts = []
        matched_folders = []
        if folder:
            clause, matched_folders = _resolve_folder_clause(account, folder, "appointment")
            parts.append(clause)
        else:
            all_clause = _all_folders_clause(account, "appointment")
            if all_clause:
                parts.append(all_clause)
        if query:
            parts.append(query)
        search_query = " ".join(parts)

        query_xml = f"<query><![CDATA[{search_query}]]></query>" if search_query else ""
        soap_body = f"""
        <SearchRequest xmlns="urn:zimbraMail"
                       types="appointment"
                       sortBy="none"
                       limit="{limit}"
                       offset="{offset}"
                       calExpandInstStart="{start_ms}"
                       calExpandInstEnd="{end_ms}">
            {query_xml}
        </SearchRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        ns_mail = 'urn:zimbraMail'

        folder_paths = {_folder_num(f["id"]): f["path"] for f in _calendar_folders(account, "appointment")}

        appointments = []
        for appt in root.findall(f'.//{{{ns_mail}}}appt'):
            duration_ms = int(appt.get('dur') or 0)

            instances = []
            for inst in appt.findall(f'{{{ns_mail}}}inst'):
                inst_start = inst.get('s')
                if not inst_start:
                    continue
                instances.append({
                    "start": _ms_to_iso(inst_start),
                    "end": _ms_to_iso(int(inst_start) + duration_ms) if duration_ms else None,
                    "recurrence_id": inst.get('ridZ', ''),
                })

            organizer_elem = appt.find(f'{{{ns_mail}}}or')
            fragment_elem = appt.find(f'{{{ns_mail}}}fr')

            record = {
                "id": appt.get('id', ''),
                "invId": appt.get('invId', ''),
                "subject": appt.get('name', ''),
                "location": appt.get('loc', ''),
                "all_day": appt.get('allDay') == '1',
                "duration_minutes": duration_ms // 60000 if duration_ms else 0,
                "start": instances[0]["start"] if instances else None,
                "end": instances[0]["end"] if instances else None,
                "occurrences_in_range": len(instances),
                "instances": instances,
                "status": _ITEM_STATUS_MAP.get(appt.get('status', ''), appt.get('status', '')),
                "my_response": _PTST_MAP.get(appt.get('ptst', ''), appt.get('ptst', '')),
                "is_organizer": appt.get('isOrg') == '1',
                "has_other_attendees": appt.get('otherAtt') == '1',
                "organizer": {
                    "email": organizer_elem.get('a', '') if organizer_elem is not None else '',
                    "name": organizer_elem.get('d', '') if organizer_elem is not None else '',
                },
                "folder": folder_paths.get(_folder_num(appt.get('l', '')), ''),
                "fragment": fragment_elem.text if fragment_elem is not None and fragment_elem.text else '',
            }
            appointments.append(record)

        # Zimbra's sortBy has no stable ordering once instances are expanded, so
        # order by the occurrence that actually falls in the requested window.
        appointments.sort(key=lambda a: a["start"] or "")

        attendee_note = None
        if include_attendees:
            if len(appointments) > 20:
                attendee_note = (f"include_attendees skipped: {len(appointments)} results exceed the 20-item cap. "
                                 f"Narrow the date range or use getAppointment for specific items.")
            else:
                for record in appointments:
                    try:
                        detail_root = query_zimbra_mail_api(
                            f'<GetAppointmentRequest xmlns="urn:zimbraMail" id="{record["id"]}"/>', account)
                        parse_zimbra_response(detail_root, namespace="urn:zimbraMail")
                        detail_appt = detail_root.find(f'.//{{{ns_mail}}}appt')
                        comp = detail_root.find(f'.//{{{ns_mail}}}comp')
                        if comp is not None:
                            record["attendees"] = _parse_attendees(comp, ns_mail, detail_appt)
                    except Exception as detail_error:
                        record["attendees_error"] = str(detail_error)

        result = {
            "status": "success",
            "account": account,
            "range": {"from": _ms_to_iso(start_ms), "to": _ms_to_iso(end_ms)},
            "folder_filter": matched_folders or (folder or "all calendars"),
            "query": search_query or None,
            "appointments": appointments,
            "count": len(appointments),
            "display_message": f"{len(appointments)} appointments for {account}"
        }
        if attendee_note:
            result["note"] = attendee_note
        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to search calendar: {e}")
        return tool_response({"status": "error", "message": f"Failed to search calendar: {str(e)}"})


@mail_read_tool()
def getAppointment(account: str, appt_id: str) -> str:
    """Get one appointment in full: description body, every attendee with their reply status, recurrence rule, and attachments. Use after searchCalendar when you need the detail behind a single meeting.

    Args:
        account: Target account email. Example: "user@example.com".
        appt_id: Appointment id from searchCalendar's `id` field. Example: "4ef3bd6d-...:819502".
    """
    logger.info(f"Getting appointment {appt_id} for account={account}")

    try:
        soap_body = f'<GetAppointmentRequest xmlns="urn:zimbraMail" id="{appt_id}" includeContent="1"/>'
        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        ns_mail = 'urn:zimbraMail'

        appt = root.find(f'.//{{{ns_mail}}}appt')
        if appt is None:
            return tool_response({
                "status": "error",
                "message": f"Appointment '{appt_id}' not found in {account}."
            })

        comp = appt.find(f'.//{{{ns_mail}}}comp')
        if comp is None:
            return tool_response({
                "status": "error",
                "message": f"Appointment '{appt_id}' has no component data."
            })

        start_elem = comp.find(f'{{{ns_mail}}}s')
        end_elem = comp.find(f'{{{ns_mail}}}e')
        desc_elem = comp.find(f'{{{ns_mail}}}desc')
        frag_elem = comp.find(f'{{{ns_mail}}}fr')
        org_elem = comp.find(f'{{{ns_mail}}}or')

        attendees = _parse_attendees(comp, ns_mail, appt)

        attachments = []
        for part in comp.iter(f'{{{ns_mail}}}mp'):
            filename = part.get('filename')
            if filename:
                attachments.append({
                    "filename": filename,
                    "content_type": part.get('ct', ''),
                    "size_bytes": int(part.get('s') or 0),
                    "part_id": part.get('part', ''),
                })

        folder_paths = {_folder_num(f["id"]): f["path"] for f in _calendar_folders(account, "appointment")}

        return tool_response({
            "status": "success",
            "account": account,
            "appointment": {
                "id": appt.get('id', ''),
                "uid": appt.get('uid', ''),
                "subject": comp.get('name', ''),
                "location": comp.get('loc', ''),
                "all_day": comp.get('allDay') == '1',
                "start": _ms_to_iso(start_elem.get('u')) if start_elem is not None else None,
                "end": _ms_to_iso(end_elem.get('u')) if end_elem is not None else None,
                "timezone": (start_elem.get('tz') if start_elem is not None else None),
                "status": _ITEM_STATUS_MAP.get(comp.get('status', ''), comp.get('status', '')),
                "free_busy": comp.get('fba', ''),
                "visibility": comp.get('class', ''),
                "organizer": {
                    "email": org_elem.get('a', '') if org_elem is not None else '',
                    "name": org_elem.get('d', '') if org_elem is not None else '',
                },
                "attendees": attendees,
                "attendee_count": len(attendees),
                "recurrence": _parse_recurrence(comp, ns_mail),
                "description": desc_elem.text if desc_elem is not None and desc_elem.text else '',
                "fragment": frag_elem.text if frag_elem is not None and frag_elem.text else '',
                "attachments": attachments,
                "folder": folder_paths.get(_folder_num(appt.get('l', '')), ''),
            },
            "display_message": f"Appointment '{comp.get('name', '')}' with {len(attendees)} attendees"
        })

    except Exception as e:
        logger.error(f"Failed to get appointment: {e}")
        message = str(e)
        if "500" in message or "no such" in message.lower():
            message = (f"Appointment '{appt_id}' could not be read from {account}. "
                       f"Check the id came from searchCalendar's `id` field "
                       f"(format '<mailbox-uuid>:<item-id>'), and that the account owns it.")
        return tool_response({"status": "error", "message": f"Failed to get appointment: {message}"})


def _parse_appt_time(value: str, all_day: bool):
    """'2026-10-05 14:00', '2026-10-05T14:00', '2026/10/05 14:00' -> datetime; date only when all_day."""
    value = str(value or "").strip().replace("T", " ")
    if all_day:
        return _parse_search_date(value.split(" ")[0])
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(value[:19] if fmt.endswith("%S") else value[:16], fmt)
        except ValueError:
            continue
    return None


def _xml_text(value: str) -> str:
    return (str(value).replace('&', '&amp;').replace('<', '&lt;')
            .replace('>', '&gt;').replace('"', '&quot;'))


@mail_read_tool()
def createAppointment(account: str,
                      subject: str,
                      start: str,
                      end: Optional[str] = None,
                      location: Optional[str] = None,
                      notes: Optional[str] = None,
                      calendar: Optional[str] = None,
                      all_day: bool = False,
                      reminder_minutes: Optional[int] = None,
                      timezone: str = "Asia/Taipei",
                      allow_duplicate: bool = False,
                      description: Optional[str] = None) -> str:
    """Create a personal appointment in an account's calendar. No attendees, so no invitations are sent.

    Before creating, the same calendar is checked for an appointment with the same subject and start; if one exists it is returned instead (set allow_duplicate=true to create anyway). The result is read back from Zimbra.

    Args:
        account: Calendar owner email. Example: "user@example.com".
        subject: Title. Example: "PVE 叢集驗收會議".
        start: Start, local time in `timezone`. Format "YYYY-MM-DD HH:MM" (or "YYYY-MM-DD" when all_day). Example: "2026-10-05 14:00".
        end: End, same format. Default: start + 1 hour (all_day: same day). For all_day, the last day of the event, inclusive.
        location: Location. Example: "台中辦公室". Default: none.
        notes: Description / notes, plain text. Default: none.
        calendar: Calendar folder name or path, fuzzy match; must match exactly one calendar. Example: "Calendar", "業務". Default: the main "Calendar".
        all_day: All-day event. Default: false.
        reminder_minutes: Pop-up reminder this many minutes before start. Default: none.
        timezone: IANA time zone of start/end. Default: "Asia/Taipei".
        allow_duplicate: Create even if the same subject already starts at the same time in that calendar. Default: false.
        description: Alias of notes (used when notes is not given).
    """
    if notes is None and description is not None:
        notes = description
    logger.info(f"Creating appointment for account={account}: {subject} @ {start}")

    try:
        if not subject or not subject.strip():
            return tool_response({"status": "error", "message": "subject is required."})
        start_dt = _parse_appt_time(start, all_day)
        if start_dt is None:
            return tool_response({"status": "error", "message":
                                  f"Invalid start '{start}'. Use 'YYYY-MM-DD HH:MM'" + (" or 'YYYY-MM-DD'" if all_day else "") + "."})
        if end:
            end_dt = _parse_appt_time(end, all_day)
            if end_dt is None:
                return tool_response({"status": "error", "message": f"Invalid end '{end}'. Use the same format as start."})
        else:
            end_dt = start_dt if all_day else start_dt + timedelta(hours=1)
        if end_dt < start_dt or (not all_day and end_dt == start_dt):
            return tool_response({"status": "error", "message": f"end ({end_dt}) must be after start ({start_dt})."})

        # Resolve the target calendar to exactly one folder
        folders = _calendar_folders(account, "appointment")
        wanted = (calendar or "Calendar").strip().lower()
        matched = [f for f in folders if f["path"].lower().strip("/") == wanted.strip("/") or f["name"].lower() == wanted]
        if not matched:
            matched = [f for f in folders if wanted in f["path"].lower() or wanted in f["name"].lower()]
        if len(matched) != 1:
            return tool_response({
                "status": "error",
                "message": (f"Calendar '{calendar or 'Calendar'}' matched {len(matched)} calendars; pass a more specific name or path."),
                "calendars": [f["path"] for f in (matched or folders)],
            })
        folder = matched[0]
        folder_id = _folder_num(folder["id"])

        if all_day:
            s_attr, e_attr = start_dt.strftime("%Y%m%d"), end_dt.strftime("%Y%m%d")
            tz_attr = ""
        else:
            s_attr, e_attr = start_dt.strftime("%Y%m%dT%H%M%S"), end_dt.strftime("%Y%m%dT%H%M%S")
            tz_attr = f' tz="{_xml_text(timezone)}"'

        # Duplicate guard: a retried tool call must not create the same appointment twice
        if not allow_duplicate:
            day = start_dt.replace(hour=0, minute=0, second=0, microsecond=0)
            dup_root = query_zimbra_mail_api(f"""
            <SearchRequest xmlns="urn:zimbraMail" types="appointment" limit="100"
                           calExpandInstStart="{int(day.timestamp() * 1000)}"
                           calExpandInstEnd="{int((day + timedelta(days=1)).timestamp() * 1000)}">
                <query>inid:{folder_id}</query>
            </SearchRequest>""", account)
            parse_zimbra_response(dup_root, namespace="urn:zimbraMail")
            ns_mail = 'urn:zimbraMail'
            for appt in dup_root.findall(f'.//{{{ns_mail}}}appt'):
                if appt.get('name', '').strip() != subject.strip():
                    continue
                for inst in appt.findall(f'{{{ns_mail}}}inst'):
                    same_start = (inst.get('allDay') == '1' or appt.get('allDay') == '1') if all_day else \
                        abs(int(inst.get('s') or 0) - int(start_dt.timestamp() * 1000)) < 60000
                    if same_start:
                        existing = json.loads(getAppointment(account, appt.get('id')))
                        return tool_response({
                            "status": "exists",
                            "message": "An appointment with the same subject and start already exists; not created. "
                                       "Pass allow_duplicate=true to create another.",
                            "appointment": existing.get("appointment", {"id": appt.get('id')}),
                        })

        alarm = ""
        if reminder_minutes is not None and int(reminder_minutes) >= 0:
            alarm = (f'<alarm action="DISPLAY"><trigger>'
                     f'<rel m="{int(reminder_minutes)}" related="START" neg="1"/></trigger></alarm>')
        desc = f"<desc>{_xml_text(notes)}</desc>" if notes else ""
        loc = f' loc="{_xml_text(location)}"' if location else ""

        soap_body = f"""
        <CreateAppointmentRequest xmlns="urn:zimbraMail">
            <m l="{folder_id}">
                <inv>
                    <comp name="{_xml_text(subject)}"{loc} allDay="{1 if all_day else 0}"
                          fb="B" fba="B" transp="O" class="PUB" status="CONF">
                        <s d="{s_attr}"{tz_attr}/>
                        <e d="{e_attr}"{tz_attr}/>
                        <or a="{_xml_text(account)}"/>
                        {desc}
                        {alarm}
                    </comp>
                </inv>
                <su>{_xml_text(subject)}</su>
                <mp ct="text/plain"><content>{_xml_text(notes or '')}</content></mp>
            </m>
        </CreateAppointmentRequest>
        """
        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        resp = root.find('.//{urn:zimbraMail}CreateAppointmentResponse')
        appt_id = resp.get('calItemId') or resp.get('apptId') if resp is not None else None
        if not appt_id:
            return tool_response({"status": "error", "message": "Zimbra did not return an appointment id."})

        # getAppointment needs the same '<mailbox-uuid>:<id>' form searchCalendar returns
        if ':' in str(folder["id"]) and ':' not in appt_id:
            appt_id = f'{str(folder["id"]).split(":")[0]}:{appt_id}'
        readback = json.loads(getAppointment(account, appt_id))
        _audit_write("createAppointment", account, {"appt_id": appt_id, "subject": subject, "start": s_attr,
                                                    "end": e_attr, "calendar": folder["path"]})
        return tool_response({
            "status": "success",
            "account": account,
            "calendar": folder["path"],
            "appointment": readback.get("appointment", {"id": appt_id}),
            "display_message": f"Created '{subject}' in {folder['path']} ({start_dt:%Y-%m-%d %H:%M}"
                               + ("" if all_day else f" - {end_dt:%H:%M}") + ")",
        })

    except Exception as e:
        logger.error(f"Failed to create appointment: {e}")
        return tool_response({"status": "error", "message": f"Failed to create appointment: {str(e)}"})


# ======================= v1.13.0: create folders, move mail =======================

_FOLDER_DISPLAY_LIMIT = int(os.getenv('ZIMBRA_FOLDER_DISPLAY_LIMIT', '100') or 100)
_PROTECTED_FOLDER_IDS = {"3", "4"}   # Trash, Junk


def _norm_folder_path(path: str) -> str:
    return "/".join(p for p in str(path or "").strip().split("/") if p != "").lower()


def _resolve_folder_exact(folders: list, ref: str):
    """Folder by id ('257' or '<uuid>:257') or exact path (case-insensitive, leading '/' optional).
    No fuzzy matching: a wrong guess here would create or move mail in the wrong place."""
    ref = str(ref or "").strip()
    if not ref:
        return None
    if ref.replace(":", "").replace("-", "").isalnum() and (ref.isdigit() or ":" in ref):
        num = _folder_num(ref)
        for f in folders:
            if _folder_num(f["id"]) == num:
                return f
    wanted = _norm_folder_path(ref)
    for f in folders:
        if _norm_folder_path(f["path"]) == wanted:
            return f
    return None


def _is_protected_folder(folders: list, folder: dict) -> bool:
    """True for Trash, Junk and anything below them."""
    if _folder_num(folder["id"]) in _PROTECTED_FOLDER_IDS:
        return True
    by_path = {_norm_folder_path(f["path"]): f for f in folders}
    parts = _norm_folder_path(folder["path"]).split("/")
    for i in range(1, len(parts)):
        anc = by_path.get("/".join(parts[:i]))
        if anc and _folder_num(anc["id"]) in _PROTECTED_FOLDER_IDS:
            return True
    return False


def _display_limit_warning(parent: dict, count: int):
    if count < _FOLDER_DISPLAY_LIMIT:
        return None
    name = parent["name"]
    m = re.match(r"^(.*?)(\s*)(\d+)$", name)
    nxt = f"{m.group(1)}{m.group(2) or ' '}{int(m.group(3)) + 1}" if m else f"{name} 2"
    return (f"'{parent['path']}' already has {count} subfolders (webmail shows {_FOLDER_DISPLAY_LIMIT} "
            f"before 'Show remaining folders'); consider creating new folders under '{nxt}'.")


def _mailbox_uuid(folders: list) -> str:
    for f in folders:
        if ":" in str(f["id"]):
            return str(f["id"]).split(":")[0]
    return ""


def _non_bmp_name_error(name: str, what: str) -> Optional[str]:
    """Zimbra's database cannot store 4-byte UTF-8 characters (most emoji) in folder or tag names."""
    bad = sorted({c for c in str(name or "") if ord(c) > 0xFFFF})
    if not bad:
        return None
    return (f"{what} names cannot contain emoji or other 4-byte characters ({' '.join(bad)}): Zimbra rejects them "
            f"with service.FAILURE. Remove them from the name; emoji are fine in subjects, locations and notes.")


def _create_folder_core(account: str, parent_ref: str, name: str, dry_run: bool) -> dict:
    name = str(name or "").strip()
    if not name:
        return {"status": "error", "message": "name is required."}
    emoji_err = _non_bmp_name_error(name, "Folder")
    if emoji_err:
        return {"status": "error", "message": emoji_err}
    if "/" in name:
        return {"status": "error", "message": "name must not contain '/'; create one level at a time."}
    folders = _get_account_folders(account)
    parent = _resolve_folder_exact(folders, parent_ref)
    if parent is None:
        return {"status": "error", "message": f"Parent folder '{parent_ref}' not found (exact path or id required). "
                                              "Use listFolders to get the exact path."}
    if parent.get("view") not in ("", "message", None):
        return {"status": "error", "message": f"Parent '{parent['path']}' is a {parent.get('view')} folder, not a mail folder."}
    if _is_protected_folder(folders, parent):
        return {"status": "error", "message": "Creating folders under Trash or Junk is not allowed."}

    child_path = f"{parent['path']}/{name}"
    existing = next((f for f in folders if _norm_folder_path(f["path"]) == _norm_folder_path(child_path)), None)
    count = parent.get("subfolder_count", 0)
    result = {"status": "success", "account": account}
    if existing:
        result.update({"id": existing["id"], "path": existing["path"], "created": False,
                       "parent_subfolder_count": count,
                       "display_message": f"Folder '{existing['path']}' already exists"})
    elif dry_run:
        result.update({"id": None, "path": child_path, "created": False, "dry_run": True,
                       "parent_subfolder_count": count,
                       "display_message": f"Dry run: would create '{child_path}'"})
    else:
        root = query_zimbra_mail_api(f"""
        <CreateFolderRequest xmlns="urn:zimbraMail">
            <folder name="{_xml_text(name)}" l="{_folder_num(parent['id'])}" view="message" fie="1"/>
        </CreateFolderRequest>""", account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        folders = _get_account_folders(account)
        created = next((f for f in folders if _norm_folder_path(f["path"]) == _norm_folder_path(child_path)), None)
        if created is None:
            return {"status": "error", "message": f"Zimbra accepted the request but '{child_path}' was not found on read-back."}
        parent = _resolve_folder_exact(folders, parent["id"]) or parent
        count = parent.get("subfolder_count", count + 1)
        _audit_write("createFolder", account, {"folder_id": created["id"], "path": created["path"]})
        result.update({"id": created["id"], "path": created["path"], "created": True,
                       "parent_subfolder_count": count,
                       "display_message": f"Created folder '{created['path']}'"})
    warning = _display_limit_warning(parent, result["parent_subfolder_count"])
    if warning:
        result["warning"] = warning
    return result


@mail_read_tool()
def createFolder(account: str, parent: str, name: str, dry_run: bool = False) -> str:
    """Create a mail folder under an existing folder. If a folder with that name already exists there, it is returned (created=false) instead of creating another.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        parent: Exact full path of the parent folder, or its folder id. No fuzzy matching. Example: "/Inbox/Projects 2".
        name: New folder name; Chinese, spaces and brackets are fine, '/' is not. Example: "客戶甲 (經銷商乙)".
        dry_run: Only report what would be created. Default: false.
    """
    logger.info(f"createFolder account={account} parent={parent} name={name} dry_run={dry_run}")
    try:
        return tool_response(_create_folder_core(account, parent, name, dry_run), "createFolder")
    except Exception as e:
        logger.error(f"Failed to create folder: {e}")
        return tool_response({"status": "error", "message": f"Failed to create folder: {str(e)}"})


@mail_read_tool()
def moveMail(account: str, msg_ids: Union[str, List[str]], target_folder: str,
             create_if_missing: bool = False, dry_run: bool = False) -> str:
    """Move one or more messages to a folder. The result is read back from Zimbra. Moving to Trash or Junk is not allowed.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        msg_ids: Message id, comma-separated ids, or a list; the ids searchMail returns ("<uuid>:<n>") or plain numbers. Example: ["a1b2...:12345", "a1b2...:12346"].
        target_folder: Exact full path of the target folder, or its folder id. No fuzzy matching. Example: "/Inbox/Projects 2/客戶甲 (經銷商乙)".
        create_if_missing: Create the last level of target_folder when it does not exist (its parent must exist). Default: false.
        dry_run: Only report what would be moved. Default: false.
    """
    logger.info(f"moveMail account={account} ids={msg_ids} target={target_folder} dry_run={dry_run}")
    try:
        ids = msg_ids if isinstance(msg_ids, list) else str(msg_ids or "").split(",")
        ids = [str(i).strip() for i in ids if str(i).strip()]
        if not ids:
            return tool_response({"status": "error", "message": "msg_ids is required."})
        if len(ids) > 500:
            return tool_response({"status": "error", "message": "At most 500 messages per call."})

        folders = _get_account_folders(account)
        uuid = _mailbox_uuid(folders)
        nums = []
        for i in ids:
            if ":" in i and uuid and i.split(":")[0] != uuid:
                return tool_response({"status": "error", "message": f"Message id '{i}' belongs to a different mailbox than {account}."})
            n = _folder_num(i)
            if not n.isdigit():
                return tool_response({"status": "error", "message": f"Invalid message id '{i}'."})
            nums.append(n)

        target = _resolve_folder_exact(folders, target_folder)
        warning = None
        folder_created = False
        if target is None:
            if not create_if_missing:
                return tool_response({"status": "error", "message": f"Target folder '{target_folder}' not found (exact path or id required). "
                                                                   "Pass create_if_missing=true to create it."})
            norm = str(target_folder).strip().strip("/")
            if "/" not in norm:
                return tool_response({"status": "error", "message": "create_if_missing needs a full path with an existing parent, e.g. '/Inbox/<name>'."})
            parent_path, leaf = norm.rsplit("/", 1)
            made = _create_folder_core(account, parent_path, leaf, dry_run)
            if made.get("status") != "success":
                return tool_response(made, "moveMail")
            warning = made.get("warning")
            folder_created = bool(made.get("created"))
            if dry_run and not made.get("id"):
                target = {"id": None, "path": made["path"], "name": leaf}
            else:
                folders = _get_account_folders(account)
                target = _resolve_folder_exact(folders, made["id"])
        if target.get("id") and _is_protected_folder(folders, target):
            return tool_response({"status": "error", "message": "Moving mail to Trash or Junk is not allowed."})
        if target.get("view") not in ("", "message", None):
            return tool_response({"status": "error", "message": f"Target '{target['path']}' is a {target.get('view')} folder, not a mail folder."})

        paths = {_folder_num(f["id"]): f["path"] for f in folders}

        def read_msgs():
            out = {}
            for n in nums:
                try:
                    r = query_zimbra_mail_api(f'<GetMsgRequest xmlns="urn:zimbraMail"><m id="{n}"/></GetMsgRequest>', account)
                    parse_zimbra_response(r, namespace="urn:zimbraMail")
                    m = r.find('.//{urn:zimbraMail}m')
                    su = m.find('{urn:zimbraMail}su') if m is not None else None
                    out[n] = {"subject": su.text if su is not None else "", "folder_num": _folder_num(m.get('l', '')) if m is not None else ""}
                except Exception as e:
                    out[n] = {"error": str(e)}
            return out

        before = read_msgs()
        missing = [n for n, v in before.items() if "error" in v]
        if missing:
            return tool_response({"status": "error", "message": f"Messages not found in {account}: {', '.join(missing)}. Nothing was moved."})

        target_num = _folder_num(target["id"]) if target.get("id") else None
        results = []
        if dry_run:
            for n in nums:
                results.append({"id": f"{uuid}:{n}" if uuid else n, "subject": before[n]["subject"],
                                "from_folder": paths.get(before[n]["folder_num"], before[n]["folder_num"]),
                                "to_folder": target["path"]})
            resp = {"status": "success", "dry_run": True, "account": account, "target_folder": target["path"],
                    "messages": results, "count": len(results),
                    "display_message": f"Dry run: would move {len(results)} message(s) to '{target['path']}'"}
        else:
            to_move = [n for n in nums if before[n]["folder_num"] != target_num]
            if to_move:
                root = query_zimbra_mail_api(f"""
                <MsgActionRequest xmlns="urn:zimbraMail">
                    <action op="move" id="{','.join(to_move)}" l="{target_num}"/>
                </MsgActionRequest>""", account)
                parse_zimbra_response(root, namespace="urn:zimbraMail")
            after = read_msgs()
            moved_ok = 0
            for n in nums:
                now = after.get(n, {})
                ok = now.get("folder_num") == target_num
                moved_ok += ok
                results.append({"id": f"{uuid}:{n}" if uuid else n, "subject": before[n]["subject"],
                                "from_folder": paths.get(before[n]["folder_num"], before[n]["folder_num"]),
                                "to_folder": paths.get(now.get("folder_num"), target["path"]) if ok else paths.get(now.get("folder_num"), now.get("folder_num")),
                                "verified": ok,
                                **({"note": "already in target"} if n not in to_move else {})})
            _audit_write("moveMail", account, {"target": target["path"], "ids": to_move, "verified": moved_ok})
            resp = {"status": "success" if moved_ok == len(nums) else "partial", "account": account,
                    "target_folder": target["path"], "folder_created": folder_created,
                    "messages": results, "count": len(results), "verified": moved_ok,
                    "display_message": f"Moved {moved_ok}/{len(nums)} message(s) to '{target['path']}'"}
        if warning:
            resp["warning"] = warning
        return tool_response(resp, "moveMail")
    except Exception as e:
        logger.error(f"Failed to move mail: {e}")
        return tool_response({"status": "error", "message": f"Failed to move mail: {str(e)}"})


# ======================= v1.12.0: attachments, text, reading helpers =======================

import base64 as _b64
import fnmatch as _fnmatch
import html as _html
import secrets as _secrets
import shutil as _shutil
import subprocess as _subprocess
import tempfile as _tempfile

_HTTP_MODE = False          # set in main: attachments are served as one-time links over HTTP


def _name_matches(filename: str, pattern: str) -> bool:
    """Shell pattern when it has wildcards ("*.pdf"); otherwise a plain substring (".pdf", "S00123")."""
    name, pat = (filename or "").lower(), pattern.lower().strip()
    if any(ch in pat for ch in "*?["):
        return _fnmatch.fnmatch(name, pat)
    return pat in name


def _attachment_choices(parts):
    return [{"part_id": p["part_id"], "filename": p["filename"]} for p in parts]
_FILE_STORE: dict = {}      # token -> {data, filename, content_type, expires}
_FILE_TTL = 600
_BASE64_MAX = 10 * 1024 * 1024
_AUDIT_LOG = os.path.expanduser(os.getenv('ZIMBRA_AUDIT_LOG', '~/.local/state/mcp_zimbra/audit.jsonl'))


def _audit_write(action: str, account: str, details: dict) -> None:
    """Append one JSON line per write (calendar, draft) to the audit log."""
    entry = {"time": datetime.now().isoformat(timespec='seconds'), "action": action, "account": account, **details}
    try:
        os.makedirs(os.path.dirname(_AUDIT_LOG), exist_ok=True)
        with open(_AUDIT_LOG, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry, ensure_ascii=False, default=str) + '\n')
    except Exception as e:
        logger.error(f"Audit log write failed: {e}")
    logger.info(f"AUDIT {action} {account} {json.dumps(details, ensure_ascii=False, default=str)[:300]}")


def _delegate_token_and_base(account: str):
    """Auth token for the mailbox REST endpoints, and the mail server base URL."""
    if zimbra_config.auth_mode == "user":
        if account.lower() != zimbra_config.user_email.lower():
            raise Exception(f"User mode: only '{zimbra_config.user_email}' is accessible, not '{account}'.")
        return get_user_auth_token(), zimbra_config.mail_url.rstrip('/')
    root = query_zimbra_api(f"""
        <DelegateAuthRequest xmlns="urn:zimbraAdmin">
            <account by="name">{account}</account>
        </DelegateAuthRequest>""", enable_cache=False)
    parse_zimbra_response(root)
    token_elem = root.find('.//{urn:zimbraAdmin}authToken')
    if token_elem is None or not token_elem.text:
        raise Exception(f"Failed to get delegated auth token for {account}")
    return token_elem.text, get_mail_base_url()


def _message_parts(account: str, msg_id: str) -> list:
    """Attachment parts of a message: [{part_id, filename, content_type, size_bytes}]."""
    root = query_zimbra_mail_api(f'<GetMsgRequest xmlns="urn:zimbraMail"><m id="{msg_id}" html="0"/></GetMsgRequest>', account)
    parse_zimbra_response(root, namespace="urn:zimbraMail")
    parts = []
    for mp in root.iter('{urn:zimbraMail}mp'):
        if mp.get('filename'):
            parts.append({"part_id": mp.get('part', ''), "filename": mp.get('filename'),
                          "content_type": mp.get('ct', ''), "size_bytes": int(mp.get('s') or 0)})
    return parts


def _download_part(account: str, msg_id: str, part_id: str):
    """(bytes, filename, content_type) of one MIME part."""
    token, base_url = _delegate_token_and_base(account)
    resp = http_session.get(f"{base_url}/service/home/~/?auth=qp&zauthtoken={token}&id={msg_id}&part={part_id}",
                            timeout=zimbra_config.request_timeout * 3)
    resp.raise_for_status()
    cd = resp.headers.get('Content-Disposition', '')
    m = re.search(r"filename\*=(?:UTF-8|utf-8)''(.+?)(?:;|$)", cd) or re.search(r'filename="?([^";\n]+)"?', cd)
    name = unquote(m.group(1).strip()) if m else f"attachment_{msg_id.split(':')[-1]}_{part_id}"
    return resp.content, os.path.basename(name), resp.headers.get('Content-Type', '').split(';')[0].strip()


def _html_to_text(html_src: str) -> str:
    """HTML mail body -> readable plain text, keeping line structure."""
    if not html_src:
        return ''
    t = re.sub(r'(?is)<(script|style|head)[^>]*>.*?</\1>', '', html_src)
    t = re.sub(r'(?i)<br\s*/?>', '\n', t)
    t = re.sub(r'(?i)</(p|div|tr|li|h[1-6]|blockquote|table)>', '\n', t)
    t = re.sub(r'(?i)<li[^>]*>', '- ', t)
    t = re.sub(r'(?i)</t[dh]>', '\t', t)
    t = re.sub(r'<[^>]+>', '', t)
    t = _html.unescape(t).replace('\xa0', ' ')
    t = re.sub(r'[ \t]+\n', '\n', t)
    t = re.sub(r'\n{3,}', '\n\n', t)
    return t.strip()


# Lines that start the quoted part of a reply, in the clients this mailbox sees.
_QUOTE_MARKERS = [
    r'^-{2,}\s*Original Message\s*-{2,}', r'^-{2,}\s*原始郵件\s*-{2,}', r'^-{2,}\s*Forwarded message',
    r'^On .{5,200}wrote:\s*$', r'^於 .{5,200}寫道[:：]\s*$', r'^在 .{5,200}寫道[:：]\s*$',
    r'^(From|寄件者|寄件人)\s*[:：]\s*.+', r'^_{10,}\s*$',
]


def _latest_reply(text: str) -> str:
    """Only the newly written part of a reply: cut at the first quote header or '>' block."""
    if not text:
        return ''
    lines = text.split('\n')
    for i, line in enumerate(lines):
        s = line.strip()
        if i > 0 and any(re.match(p, s, re.I) for p in _QUOTE_MARKERS):
            return '\n'.join(lines[:i]).strip()
        if s.startswith('>') and i > 0 and all(l.strip().startswith('>') or not l.strip() for l in lines[i:i + 3]):
            return '\n'.join(lines[:i]).strip()
    return text.strip()


def _folder_paths(account: str) -> dict:
    """folder number -> path, for labelling search results."""
    try:
        return {_folder_num(f["id"]): f["path"] for f in _get_account_folders(account)}
    except Exception:
        return {}


def _account_addresses(account: str) -> set:
    """The account's own address and aliases, lowercase."""
    addrs = {account.lower()}
    try:
        if zimbra_config.auth_mode == "admin":
            root = query_zimbra_api(f'<GetAccountRequest xmlns="urn:zimbraAdmin" attrs="zimbraMailAlias">'
                                    f'<account by="name">{account}</account></GetAccountRequest>')
            for a in root.iter('{urn:zimbraAdmin}a'):
                if a.get('n') == 'zimbraMailAlias' and a.text:
                    addrs.add(a.text.lower())
    except Exception as e:
        logger.debug(f"alias lookup failed for {account}: {e}")
    return addrs


def _deliver_file(data: bytes, filename: str, content_type: str, return_mode: str, save_dir: str, request_base: str = ''):
    """Hand a file to the caller: one-time URL (HTTP), base64, or a saved file (stdio)."""
    info = {"filename": filename, "content_type": content_type, "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}
    mode = return_mode or ("url" if _HTTP_MODE else "file")
    if mode == "base64":
        if len(data) > _BASE64_MAX:
            raise ValueError(f"{filename} is {len(data)} bytes, over the base64 limit of {_BASE64_MAX}; use return_mode='url'")
        info["content_base64"] = _b64.b64encode(data).decode()
    elif mode == "url":
        if not _HTTP_MODE:
            raise ValueError("return_mode='url' needs the server to run over HTTP (sse / streamable-http)")
        now = time.time()
        for k in [k for k, v in _FILE_STORE.items() if v["expires"] < now]:
            _FILE_STORE.pop(k, None)
        token = _secrets.token_urlsafe(24)
        _FILE_STORE[token] = {"data": data, "filename": filename, "content_type": content_type or 'application/octet-stream',
                              "expires": now + _FILE_TTL}
        safe = quote(filename)
        info.update({"url": f"{request_base}/dl/{token}/{safe}", "expires_in_seconds": _FILE_TTL,
                     "how_to_save": f"curl -fsSo '{filename}' '<url>'"})
    else:
        d = os.path.expanduser(save_dir or "~/Downloads")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, filename)
        with open(path, 'wb') as f:
            f.write(data)
        info["filepath"] = path
    return info


async def _serve_download(request):
    from starlette.responses import Response, PlainTextResponse
    item = _FILE_STORE.get(request.path_params['token'])
    if not item or item["expires"] < time.time():
        return PlainTextResponse('Link expired or not found', status_code=404)
    disp = "attachment; filename*=UTF-8''" + quote(item["filename"])
    return Response(item["data"], media_type=item["content_type"], headers={'Content-Disposition': disp})


def _download_route():
    from starlette.routing import Route
    return Route("/dl/{token}/{filename:path}", endpoint=_serve_download)


def _request_base(ctx) -> str:
    try:
        return str(ctx.request_context.request.base_url).rstrip('/')
    except Exception:
        return ''


@mail_read_tool()
def getMailAttachment(account: str,
                      msg_id: Optional[str] = None,
                      part_id: Optional[str] = None,
                      filename_pattern: Optional[str] = None,
                      filename: Optional[str] = None,
                      return_mode: Optional[str] = None,
                      save_dir: str = "~/Downloads",
                      message_id: Optional[str] = None,
                      ctx: Context = None) -> str:
    """Get email attachment(s): as a download link, base64 content, or a saved file.

    Pick the attachment by part_id (from getMailDetail) or by filename_pattern - no need to
    call getMailDetail first. A pattern can match several attachments; all are returned.

    Args:
        account: Account email. Example: "user@example.com".
        msg_id: Message ID from searchMail "id". ("message_id" is accepted too.)
        part_id: Attachment part ID, e.g. "2". Optional when filename_pattern is given.
        filename_pattern: Pattern on the attachment name, case-insensitive: "*-A4.pdf" style, or plain
            text matched anywhere in the name (".pdf", "S00123").
        filename: Name to give the file (single attachment only). Example: "FS36743277-A4-Company.pdf".
        return_mode: "url" (one-time link, 10 min, default on HTTP servers; fetch with curl),
                     "base64" (content in the response, up to 10 MB), or "file" (save on the server, default for stdio).
        save_dir: Directory for return_mode="file". Default "~/Downloads".
    """
    msg_id = msg_id or message_id
    logger.info(f"Getting attachment: account={account}, msg_id={msg_id}, part={part_id}, pattern={filename_pattern}")
    if not msg_id:
        return tool_response({"status": "error", "message": "msg_id is required (the 'id' from searchMail)."})
    if not part_id and not filename_pattern:
        return tool_response({"status": "error", "message": "Give part_id, or filename_pattern such as '*.pdf'."})
    try:
        if part_id:
            targets = [{"part_id": part_id, "filename": None}]
        else:
            parts = _message_parts(account, msg_id)
            targets = [p for p in parts if _name_matches(p["filename"], filename_pattern)]
            if not targets:
                return tool_response({"status": "error", "message": f"No attachment matches '{filename_pattern}'.",
                                      "attachments": _attachment_choices(parts)})
        if filename and len(targets) > 1:
            return tool_response({"status": "error", "message": f"filename can only be used for one attachment; "
                                  f"pattern matched {len(targets)}: {[t['filename'] for t in targets]}"})
        base = _request_base(ctx)
        files = []
        for t in targets:
            data, name, ctype = _download_part(account, msg_id, t["part_id"])
            name = os.path.basename(filename) if filename else (t["filename"] or name)
            files.append({"part_id": t["part_id"], **_deliver_file(data, name, ctype, return_mode, save_dir, base)})
        return tool_response({"status": "success", "account": account, "msg_id": msg_id,
                              "files": files, "count": len(files)})
    except Exception as e:
        logger.error(f"Failed to get attachment: {e}")
        return tool_response({"status": "error", "message": f"Failed to get attachment: {e}"})


def _pdf_text(data: bytes, ocr: str) -> dict:
    """Text of a PDF: text layer via pdftotext, OCR (tesseract chi_tra+eng) when there is none."""
    with _tempfile.TemporaryDirectory() as d:
        pdf = os.path.join(d, "in.pdf")
        with open(pdf, 'wb') as f:
            f.write(data)
        pages = 0
        try:
            info = _subprocess.run(["pdfinfo", pdf], capture_output=True, text=True, timeout=30).stdout
            m = re.search(r'^Pages:\s+(\d+)', info, re.M)
            pages = int(m.group(1)) if m else 0
        except Exception:
            pass
        text = _subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True, timeout=60).stdout
        need_ocr = ocr == "always" or (ocr == "auto" and len(re.sub(r'\s', '', text)) < 30 * max(pages, 1))
        if not need_ocr:
            return {"text": text, "pages": pages, "ocr_used": False}
        if not _shutil.which("tesseract"):
            return {"text": text, "pages": pages, "ocr_used": False,
                    "note": "No text layer and tesseract is not installed on the server; OCR unavailable."}
        _subprocess.run(["pdftoppm", "-r", "200", "-png", pdf, os.path.join(d, "p")], check=True, timeout=180)
        out = []
        for png in sorted(p for p in os.listdir(d) if p.startswith("p") and p.endswith(".png")):
            out.append(_subprocess.run(["tesseract", os.path.join(d, png), "-", "-l", "chi_tra+eng"],
                                       capture_output=True, text=True, timeout=180).stdout)
        return {"text": "\n\f".join(out), "pages": pages or len(out), "ocr_used": True}


@mail_read_tool()
def getAttachmentText(account: str,
                      msg_id: Optional[str] = None,
                      part_id: Optional[str] = None,
                      filename_pattern: Optional[str] = None,
                      ocr: str = "auto",
                      max_chars: int = 30000,
                      message_id: Optional[str] = None) -> str:
    """Extract the text of an attachment - PDF (text layer, or OCR when it is a scan), images (OCR), text files.
    Use for purchase orders, invoices and quotes sent as PDF.

    Args:
        account: Account email.
        msg_id: Message ID from searchMail "id". ("message_id" is accepted too.)
        part_id: Attachment part ID. Optional: with neither part_id nor filename_pattern, a
            message with one attachment uses it; with several, the error lists their part_ids.
        filename_pattern: "*.pdf" style pattern, or plain text matched anywhere in the name
            (".pdf", "S00123"). First match is used.
        ocr: "auto" (only when a PDF has no text layer), "always", or "never". OCR language: Traditional Chinese + English.
        max_chars: Truncate the text to this many characters. Default 30000.
    """
    msg_id = msg_id or message_id
    if not msg_id:
        return tool_response({"status": "error", "message": "msg_id is required (the 'id' from searchMail)."})
    try:
        if not part_id:
            all_parts = _message_parts(account, msg_id)
            if filename_pattern:
                parts = [p for p in all_parts if _name_matches(p["filename"], filename_pattern)]
            else:
                # No selector: the only attachment is unambiguous; otherwise say which ones exist
                parts = all_parts if len(all_parts) == 1 else []
            if not parts:
                if not all_parts:
                    return tool_response({"status": "error", "message": "This message has no attachments."})
                return tool_response({"status": "error",
                                      "message": (f"No attachment matches '{filename_pattern}'." if filename_pattern
                                                  else "Several attachments - give part_id or filename_pattern."),
                                      "attachments": _attachment_choices(all_parts)})
            part_id = parts[0]["part_id"]
        data, name, ctype = _download_part(account, msg_id, part_id)
        lname = name.lower()
        if ctype == 'application/pdf' or lname.endswith('.pdf'):
            res = _pdf_text(data, ocr)
        elif ctype.startswith('image/') or lname.endswith(('.png', '.jpg', '.jpeg', '.tif', '.tiff')):
            if not _shutil.which("tesseract"):
                return tool_response({"status": "error", "message": "Image attachment and tesseract is not installed on the server."})
            with _tempfile.NamedTemporaryFile(suffix=os.path.splitext(lname)[1] or '.png') as f:
                f.write(data); f.flush()
                text = _subprocess.run(["tesseract", f.name, "-", "-l", "chi_tra+eng"], capture_output=True, text=True,
                                       timeout=180).stdout
            res = {"text": text, "pages": 1, "ocr_used": True}
        elif ctype.startswith('text/') or lname.endswith(('.txt', '.csv', '.eml')):
            res = {"text": data.decode('utf-8', errors='replace'), "pages": 1, "ocr_used": False}
        elif ctype == 'text/html' or lname.endswith(('.htm', '.html')):
            res = {"text": _html_to_text(data.decode('utf-8', errors='replace')), "pages": 1, "ocr_used": False}
        else:
            return tool_response({"status": "error", "message": f"Unsupported attachment type {ctype} ({name}). "
                                  f"Use getMailAttachment to download it."})
        text = res["text"]
        out = {"status": "success", "filename": name, "content_type": ctype, "pages": res["pages"],
               "ocr_used": res["ocr_used"], "chars": len(text), "text": text[:max(1, max_chars)]}
        if len(text) > max_chars:
            out["truncated"] = True
        if res.get("note"):
            out["note"] = res["note"]
        return tool_response(out)
    except Exception as e:
        logger.error(f"Failed to extract attachment text: {e}")
        return tool_response({"status": "error", "message": f"Failed to extract attachment text: {e}"})


def _parse_msg_body(msg_elem, ns_mail: str):
    """(body_text, body_html, attachments) from a GetMsg <m> fetched with html=1."""
    text, html_body, attachments = '', '', []
    for mp in msg_elem.iter(f'{{{ns_mail}}}mp'):
        ct = mp.get('ct', '')
        content = mp.find(f'{{{ns_mail}}}content')
        if mp.get('filename'):
            attachments.append({"filename": mp.get('filename'), "content_type": ct,
                                "size_bytes": int(mp.get('s') or 0), "part_id": mp.get('part', '')})
            continue
        if content is not None and content.text:
            if ct == 'text/html' and not html_body:
                html_body = content.text
            elif ct == 'text/plain' and not text:
                text = content.text
    if not text and html_body:
        text = _html_to_text(html_body)
    return text, html_body, attachments


@mail_read_tool()
def getMailDetails(account: str, msg_ids: List[str], include_html: bool = False, max_body_chars: int = 3000) -> str:
    """Read several messages in one call (up to 50): headers, plain-text body, the latest reply
    without quoted history, and attachment list. Use instead of calling getMailDetail in a loop.

    Args:
        account: Account email.
        msg_ids: Message IDs from searchMail "id" (max 50).
        include_html: Also return the HTML body. Default false.
        max_body_chars: Truncate each body to this many characters. Default 3000.
    """
    if not msg_ids:
        return tool_response({"status": "error", "message": "msg_ids is required."})
    if len(msg_ids) > 50:
        return tool_response({"status": "error", "message": f"At most 50 messages per call, got {len(msg_ids)}."})
    ns_mail = 'urn:zimbraMail'
    paths = _folder_paths(account)
    out, errors = [], []
    for mid in msg_ids:
        try:
            root = query_zimbra_mail_api(f'<GetMsgRequest xmlns="urn:zimbraMail"><m id="{mid}" html="1" needExp="1"/></GetMsgRequest>', account)
            parse_zimbra_response(root, namespace=ns_mail)
            m = root.find(f'.//{{{ns_mail}}}m')
            if m is None:
                errors.append({"id": mid, "error": "not found"}); continue
            text, html_body, atts = _parse_msg_body(m, ns_mail)
            addrs = {"from": [], "to": [], "cc": []}
            for e in m.findall(f'{{{ns_mail}}}e'):
                key = {'f': 'from', 't': 'to', 'c': 'cc'}.get(e.get('t'))
                if key:
                    addrs[key].append(f"{e.get('p') or e.get('d', '')} <{e.get('a', '')}>".strip())
            su = m.find(f'{{{ns_mail}}}su')
            item = {"id": m.get('id'), "conversation_id": m.get('cid'), "folder": paths.get(_folder_num(m.get('l', '')), ''),
                    "date": _ms_to_iso(m.get('d')), "subject": su.text if su is not None else '', **addrs,
                    "body_text": text[:max_body_chars], "body_latest": _latest_reply(text)[:max_body_chars],
                    "attachments": atts or None}
            if include_html:
                item["body_html"] = html_body[:max_body_chars * 3]
            out.append(item)
        except Exception as e:
            errors.append({"id": mid, "error": str(e)[:200]})
    return tool_response({"status": "success", "account": account, "messages": out, "count": len(out),
                          "errors": errors or None})


async def _poll_search(account: str, args: dict) -> dict:
    return json.loads(await asyncio.to_thread(searchMail, account, **args))


@mail_read_tool()
async def waitForMail(account: str,
                      sender: Optional[str] = None,
                      subject: Optional[str] = None,
                      since: Optional[str] = None,
                      timeout_sec: int = 300,
                      poll_sec: int = 15,
                      folder: Optional[str] = None) -> str:
    """Wait until a new message matching sender / subject arrives, then return it.
    Use after triggering something that sends mail (e.g. issuing an e-invoice) instead of a sleep-and-search loop.

    Args:
        account: Account email.
        sender: Sender address or domain (partial). Example: "einvoice@example.com".
        subject: Subject text (partial).
        since: Only mail received at or after this time, "YYYY-MM-DDTHH:MM:SS" local time. Default: now.
        timeout_sec: Give up after this many seconds (max 600). Default 300. Returns an empty result on timeout.
        poll_sec: Seconds between checks (min 5). Default 15.
        folder: Limit to a folder. Default: all folders.
    """
    if not sender and not subject:
        return tool_response({"status": "error", "message": "Give sender and/or subject to wait for."})
    start = datetime.now()
    since = since or start.strftime('%Y-%m-%dT%H:%M:%S')
    deadline = time.time() + max(5, min(int(timeout_sec), 600))
    args = {"sender": sender, "subject": subject, "since": since, "folder": folder, "limit": 10}
    args = {k: v for k, v in args.items() if v is not None}
    checks = 0
    while True:
        checks += 1
        res = await _poll_search(account, args)
        if res.get("status") == "error":
            return tool_response(res)
        if res.get("messages"):
            return tool_response({"status": "found", "waited_seconds": int((datetime.now() - start).total_seconds()),
                                  "checks": checks, "messages": res["messages"]})
        if time.time() >= deadline:
            return tool_response({"status": "timeout", "waited_seconds": int((datetime.now() - start).total_seconds()),
                                  "checks": checks, "messages": [],
                                  "message": "No matching mail arrived before the timeout."})
        await asyncio.sleep(max(5, int(poll_sec)))


def _get_appt(account: str, appt_id: str):
    ns = 'urn:zimbraMail'
    root = query_zimbra_mail_api(f'<GetAppointmentRequest xmlns="urn:zimbraMail" id="{appt_id}"/>', account)
    parse_zimbra_response(root, namespace=ns)
    appt = root.find(f'.//{{{ns}}}appt')
    if appt is None:
        raise ValueError(f"Appointment '{appt_id}' not found.")
    inv = appt.find(f'{{{ns}}}inv')
    comp = appt.find(f'.//{{{ns}}}comp')
    if inv is None or comp is None:
        raise ValueError(f"Appointment '{appt_id}' has no invite data.")
    return appt, inv, comp


def _appt_folder_guard(account: str, appt, allow_other_calendar: bool):
    """Writes default to the main 'Calendar'; other calendars (shared/family) need an explicit opt-in."""
    path = _folder_paths(account).get(_folder_num(appt.get('l', '')), '')
    if path.strip('/').lower() != 'calendar' and not allow_other_calendar:
        raise ValueError(f"This appointment is in calendar '{path}', not the main 'Calendar'. "
                         f"Pass allow_other_calendar=true if you really mean to change it.")
    return path


@mail_read_tool()
def updateAppointment(account: str,
                      appt_id: str,
                      subject: Optional[str] = None,
                      start: Optional[str] = None,
                      end: Optional[str] = None,
                      location: Optional[str] = None,
                      notes: Optional[str] = None,
                      reminder_minutes: Optional[int] = None,
                      timezone: str = "Asia/Taipei",
                      allow_other_calendar: bool = False,
                      dry_run: bool = False,
                      description: Optional[str] = None) -> str:
    """Change a personal appointment (no attendees). Only the arguments you pass change.

    Appointments outside the main 'Calendar' (e.g. a family calendar) are refused unless
    allow_other_calendar=true. Appointments with attendees are refused (changing them sends updates).

    Args:
        account: Calendar owner email.
        appt_id: Appointment id from searchCalendar / createAppointment.
        subject, location, notes: New values.
        start, end: "YYYY-MM-DD HH:MM" local time in `timezone` (dates only for all-day events).
        reminder_minutes: New pop-up reminder (minutes before start); 0 keeps a reminder at start.
        timezone: IANA time zone. Default "Asia/Taipei".
        allow_other_calendar: Allow changing an appointment in a calendar other than 'Calendar'.
        dry_run: Show the change without writing.
        description: Alias of notes (used when notes is not given).
    """
    if notes is None and description is not None:
        notes = description
    try:
        appt, inv, comp = _get_appt(account, appt_id)
        cal = _appt_folder_guard(account, appt, allow_other_calendar)
        ns = 'urn:zimbraMail'
        if comp.findall(f'{{{ns}}}at'):
            return tool_response({"status": "error", "message": "This appointment has attendees; changing it would send "
                                  "updates to them. Change it in the Zimbra web client."})
        all_day = comp.get('allDay') == '1'
        s_el, e_el = comp.find(f'{{{ns}}}s'), comp.find(f'{{{ns}}}e')
        new_s = _parse_appt_time(start, all_day) if start else None
        new_e = _parse_appt_time(end, all_day) if end else None
        if (start and not new_s) or (end and not new_e):
            return tool_response({"status": "error", "message": "Invalid start/end; use 'YYYY-MM-DD HH:MM'."})
        fmt = "%Y%m%d" if all_day else "%Y%m%dT%H%M%S"
        s_attr = new_s.strftime(fmt) if new_s else s_el.get('d')
        e_attr = new_e.strftime(fmt) if new_e else (e_el.get('d') if e_el is not None else s_attr)
        tz = '' if all_day else f' tz="{_xml_text(timezone if (new_s or new_e) else (s_el.get("tz") or timezone))}"'
        name = subject if subject is not None else comp.get('name', '')
        loc = location if location is not None else comp.get('loc', '')
        desc_el = comp.find(f'{{{ns}}}desc')
        desc = notes if notes is not None else (desc_el.text if desc_el is not None and desc_el.text else '')
        changes = {k: v for k, v in (("subject", subject), ("start", start), ("end", end), ("location", location),
                                     ("notes", notes), ("reminder_minutes", reminder_minutes)) if v is not None}
        if not changes:
            return tool_response({"status": "error", "message": "Nothing to change."})
        if dry_run:
            return tool_response({"status": "dry_run", "appointment": appt_id, "calendar": cal, "changes": changes})
        alarm = ''
        if reminder_minutes is not None:
            alarm = (f'<alarm action="DISPLAY"><trigger><rel m="{int(reminder_minutes)}" related="START" neg="1"/>'
                     f'</trigger></alarm>')
        else:
            old_alarm = comp.find(f'{{{ns}}}alarm/{{{ns}}}trigger/{{{ns}}}rel')
            if old_alarm is not None:
                alarm = (f'<alarm action="DISPLAY"><trigger><rel m="{old_alarm.get("m", "15")}" related="START" neg="1"/>'
                         f'</trigger></alarm>')
        inv_id = f"{appt.get('id')}-{inv.get('id')}"
        soap = f"""
        <ModifyAppointmentRequest xmlns="urn:zimbraMail" id="{inv_id}" comp="0">
            <m>
                <inv>
                    <comp name="{_xml_text(name)}" loc="{_xml_text(loc)}" allDay="{1 if all_day else 0}"
                          fb="{comp.get('fb', 'B')}" fba="{comp.get('fba', 'B')}" transp="{comp.get('transp', 'O')}"
                          class="{comp.get('class', 'PUB')}" status="{comp.get('status', 'CONF')}">
                        <s d="{s_attr}"{tz}/>
                        <e d="{e_attr}"{tz}/>
                        <or a="{_xml_text(account)}"/>
                        {f'<desc>{_xml_text(desc)}</desc>' if desc else ''}
                        {alarm}
                    </comp>
                </inv>
                <su>{_xml_text(name)}</su>
                <mp ct="text/plain"><content>{_xml_text(desc)}</content></mp>
            </m>
        </ModifyAppointmentRequest>"""
        root = query_zimbra_mail_api(soap, account)
        parse_zimbra_response(root, namespace=ns)
        _audit_write("updateAppointment", account, {"appt_id": appt_id, "calendar": cal, "changes": changes})
        readback = json.loads(getAppointment(account, appt_id))
        return tool_response({"status": "success", "calendar": cal, "changes": changes,
                              "appointment": readback.get("appointment")})
    except Exception as e:
        logger.error(f"Failed to update appointment: {e}")
        return tool_response({"status": "error", "message": f"Failed to update appointment: {e}"})


@mail_read_tool()
def deleteAppointment(account: str, appt_id: str, confirm: bool = False, allow_other_calendar: bool = False) -> str:
    """Delete a personal appointment (no attendees). Without confirm=true only shows what would be deleted.

    Appointments outside the main 'Calendar' are refused unless allow_other_calendar=true;
    appointments with attendees are refused (deleting them would send cancellations).

    Args:
        account: Calendar owner email.
        appt_id: Appointment id from searchCalendar / createAppointment.
        confirm: Must be true to delete.
        allow_other_calendar: Allow deleting from a calendar other than 'Calendar'.
    """
    try:
        appt, inv, comp = _get_appt(account, appt_id)
        cal = _appt_folder_guard(account, appt, allow_other_calendar)
        ns = 'urn:zimbraMail'
        if comp.findall(f'{{{ns}}}at'):
            return tool_response({"status": "error", "message": "This appointment has attendees; deleting it would send "
                                  "cancellations. Delete it in the Zimbra web client."})
        summary = json.loads(getAppointment(account, appt_id)).get("appointment", {})
        brief = {k: summary.get(k) for k in ("id", "subject", "start", "end", "location")}
        if not confirm:
            return tool_response({"status": "preview", "message": "Pass confirm=true to delete.", "calendar": cal,
                                  "appointment": brief})
        inv_id = f"{appt.get('id')}-{inv.get('id')}"
        root = query_zimbra_mail_api(f'<CancelAppointmentRequest xmlns="urn:zimbraMail" id="{inv_id}" comp="0"/>', account)
        parse_zimbra_response(root, namespace=ns)
        _audit_write("deleteAppointment", account, {"calendar": cal, **brief})
        return tool_response({"status": "deleted", "calendar": cal, "appointment": brief})
    except Exception as e:
        logger.error(f"Failed to delete appointment: {e}")
        return tool_response({"status": "error", "message": f"Failed to delete appointment: {e}"})


def _upload_attachment(account: str, data: bytes, filename: str, content_type: str) -> str:
    """Upload a file to the mailbox upload servlet; returns the upload id (aid) for a draft."""
    # The draft is saved with the admin token acting on the account (name=<account>;
    # aname=<admin>), and Zimbra looks the upload up under the *authenticated* account:
    # an upload made with the delegated token failed with "mismatched accountId for
    # upload". So in admin mode upload through the admin port with the admin token.
    if zimbra_config.auth_mode == "user":
        token, base_url = _delegate_token_and_base(account)
        cookies = {"ZM_AUTH_TOKEN": token}
    else:
        u = urlparse(zimbra_config.admin_url)
        base_url = f"{u.scheme}://{u.netloc}"
        cookies = {"ZM_ADMIN_AUTH_TOKEN": get_auth_token()}
    # Raw upload (file as the request body); the multipart form got "204,'null'" back.
    resp = http_session.post(f"{base_url}/service/upload?fmt=raw,extended", cookies=cookies,
                             data=data, timeout=zimbra_config.request_timeout * 3,
                             headers={"Content-Type": content_type or 'application/octet-stream',
                                      "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"})
    resp.raise_for_status()
    m = re.search(r'"aid"\s*:\s*"([^"]+)"', resp.text) or re.search(r"'([0-9a-f-]+:[0-9a-f-]+)'", resp.text)
    if not m:
        raise Exception(f"Upload failed: {resp.text[:200]}")
    return m.group(1)


@mail_read_tool()
def searchTasks(account: str,
                folder: Optional[str] = None,
                status: Optional[str] = None,
                due_before: Optional[str] = None,
                due_after: Optional[str] = None,
                query: Optional[str] = None,
                limit: int = 50,
                offset: int = 0,
                priority: Optional[str] = None,
                tags: Optional[Union[str, List[str]]] = None,
                tags_match: str = "any") -> str:
    """Search an account's Zimbra Tasks. Use to review outstanding to-dos, or to cross-check a mail-derived task list against what is already recorded.

    Status and due-date filters are applied after fetching, because Zimbra's task search has no reliable server-side operator for them. Task folders are small so this stays cheap.

    Args:
        account: Target account email. Example: "user@example.com".
        folder: Limit to one task folder. Fuzzy match on name or path. Example: "Tasks/待辦", "維護期間專案". Default: all task folders.
        status: Filter by state. Values: "not-started"/"未開始" (also "needs-action"), "in-progress"/"進行中", "completed"/"已完成", "deferred"/"延後", "waiting"/"等待他人"; comma-separate several, or "open" for everything not completed. Default: all.
        due_before: Only tasks due on or before this date. Accepts YYYY-MM-DD, YYYY/MM/DD, MM/DD/YYYY. Tasks with no due date are excluded when set.
        due_after: Only tasks due on or after this date. Same formats and exclusion rule.
        query: Extra Zimbra search terms matched against subject and notes. Default: no term filter.
        limit: Max results after filtering. Default: 50. Range: 1-500.
        offset: Starting position for pagination. Default: 0.
        priority: Filter by priority: "high"/"高", "normal"/"正常", "low"/"低"; comma-separate several. Default: all.
        tags: Only tasks with these tags (names from listTags; list or comma-separated). Default: no tag filter.
        tags_match: "any" (at least one of the tags) or "all" (every tag). Default: "any".

    Each task has id, subject, location, status, percent_complete, priority, start_date, due_date, folder and the first part of the notes; use getTask for full notes, reminder and attachments.
    """
    logger.info(f"Searching tasks for account={account}, folder={folder}, status={status}, priority={priority}")

    try:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))

        wanted_status = None
        if status:
            wanted_status = set()
            for key in str(status).split(","):
                key = key.strip().lower()
                if not key:
                    continue
                if key in ("open", "未完成"):
                    wanted_status |= {"NEED", "INPR", "DEFERRED", "WAITING"}
                    continue
                code = _TASK_STATUS_IN.get(key)
                if code is None:
                    return tool_response({
                        "status": "error",
                        "message": f"Invalid status '{key}'. Use not-started, in-progress, completed, deferred, waiting or open."
                    })
                wanted_status.add(code)
        wanted_prio = None
        if priority:
            wanted_prio = set()
            for key in str(priority).split(","):
                if not key.strip():
                    continue
                code = _task_priority_code(key)
                if code is None:
                    return tool_response({"status": "error", "message": f"Invalid priority '{key}'. Use high, normal or low."})
                wanted_prio.add(_PRIORITY_MAP[code])

        due_before_dt = None
        if due_before:
            due_before_dt = _parse_search_date(due_before)
            if due_before_dt is None:
                return tool_response({"status": "error", "message": f"Invalid due_before '{due_before}'."})
            due_before_dt += timedelta(days=1)

        due_after_dt = None
        if due_after:
            due_after_dt = _parse_search_date(due_after)
            if due_after_dt is None:
                return tool_response({"status": "error", "message": f"Invalid due_after '{due_after}'."})

        tag_list = _tag_list_arg(tags) or []
        unknown_tags = []
        if tag_list:
            match_all = str(tags_match or "any").strip().lower() in ("all", "全部")
            if str(tags_match or "any").strip().lower() not in ("any", "all", "任一", "全部"):
                return tool_response({"status": "error", "message": f"Invalid tags_match '{tags_match}'. Use any or all."})
            known = {t["name"].lower(): t["name"] for t in _get_tags(account)}
            unknown_tags = [x for x in tag_list if x.lower() not in known]
            usable = [known[x.lower()] for x in tag_list if x.lower() in known]
            if (match_all and unknown_tags) or not usable:
                return tool_response({"status": "success", "account": account, "tasks": [], "count": 0,
                                      "total_matched": 0, "unknown_tags": unknown_tags,
                                      "display_message": f"No such tag: {', '.join(unknown_tags)} (see listTags)"})
            for x in usable:
                if '"' in x or '\\' in x:
                    return tool_response({"status": "error", "message": f"Tag '{x}' cannot be used in a search."})
            terms = [f'tag:"{x}"' for x in usable]
            tag_clause = " ".join(terms) if match_all else ("(" + " OR ".join(terms) + ")" if len(terms) > 1 else terms[0])

        parts = []
        matched_folders = []
        if folder:
            clause, matched_folders = _resolve_folder_clause(account, folder, "task")
            parts.append(clause)
        else:
            all_clause = _all_folders_clause(account, "task")
            if all_clause:
                parts.append(all_clause)
        if query:
            parts.append(query)
        if tag_list:
            parts.append(tag_clause)
        search_query = " ".join(parts)

        query_xml = f"<query><![CDATA[{search_query}]]></query>" if search_query else ""
        # Post-filtering means the server cap must exceed the caller's limit.
        fetch_limit = min(500, max(limit + offset, 100))
        soap_body = f"""
        <SearchRequest xmlns="urn:zimbraMail"
                       types="task"
                       sortBy="taskDueAsc"
                       limit="{fetch_limit}"
                       offset="0">
            {query_xml}
        </SearchRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        ns_mail = 'urn:zimbraMail'

        folder_paths = {_folder_num(f["id"]): f["path"] for f in _calendar_folders(account, "task")}

        tasks = []
        for task in root.findall(f'.//{{{ns_mail}}}task'):
            raw_status = task.get('status', '')
            if wanted_status and raw_status not in wanted_status:
                continue
            priority_v = task.get('priority', '')
            if wanted_prio and _PRIORITY_MAP.get(priority_v, 'normal') not in wanted_prio:
                continue

            # <inst s=...> is the START date; the due date is <inst dueDate=...>
            # (before v1.17.0 the start date was reported as "due" by mistake).
            due_ms = start_ms = None
            inst = task.find(f'{{{ns_mail}}}inst')
            if inst is not None and inst.get('dueDate'):
                due_ms = int(inst.get('dueDate'))
            elif task.get('dueDate'):
                due_ms = int(task.get('dueDate'))
            if inst is not None and inst.get('s'):
                start_ms = int(inst.get('s'))

            if due_before_dt or due_after_dt:
                if due_ms is None:
                    continue
                due_dt = datetime.fromtimestamp(due_ms / 1000)
                if due_before_dt and due_dt >= due_before_dt:
                    continue
                if due_after_dt and due_dt < due_after_dt:
                    continue

            frag_elem = task.find(f'{{{ns_mail}}}fr')
            priority = task.get('priority', '')

            prio_name = _PRIORITY_MAP.get(priority, priority)
            tasks.append({
                "id": task.get('id', ''),
                "invId": task.get('invId', ''),
                "subject": task.get('name', ''),
                "location": task.get('loc', ''),
                "status": _ITEM_STATUS_MAP.get(raw_status, raw_status),
                "status_zh": _TASK_STATUS_ZH.get(raw_status, ''),
                "percent_complete": int(task.get('percentComplete') or 0),
                "priority": prio_name,
                "priority_zh": _TASK_PRIORITY_ZH.get(prio_name, ''),
                "priority_value": priority,
                "start_date": _ms_day(start_ms),
                "due_date": _ms_day(due_ms),
                "due": _ms_to_iso(due_ms),
                "has_reminder": task.get('alarm') == '1' or task.find(f'{{{ns_mail}}}alarmData') is not None,
                "tags": [x for x in (task.get('tn') or '').split(',') if x],
                "created": _ms_to_iso(task.get('d')),
                "folder": folder_paths.get(_folder_num(task.get('l', '')), ''),
                "notes": frag_elem.text if frag_elem is not None and frag_elem.text else '',
            })

        total_matched = len(tasks)
        page = tasks[offset:offset + limit]

        return tool_response({
            "status": "success",
            "account": account,
            "folder_filter": matched_folders or (folder or "all task folders"),
            "status_filter": status or "all",
            "priority_filter": priority or "all",
            **({"tags_filter": {"tags": tag_list, "match": tags_match}, "unknown_tags": unknown_tags or None}
               if tag_list else {}),
            "tasks": page,
            "count": len(page),
            "total_matched": total_matched,
            "display_message": f"{len(page)} of {total_matched} tasks for {account}"
        })

    except Exception as e:
        logger.error(f"Failed to search tasks: {e}")
        return tool_response({"status": "error", "message": f"Failed to search tasks: {str(e)}"})


# ======================= v1.17.0: task write tools =======================
# Tasks are calendar items of type "task". Start and due dates are whole days (allDay=1),
# the reminder is an absolute time. Every write here supports dry_run, reads the result
# back from Zimbra, and is appended to the audit log.

_TASK_DEFAULT_FOLDER_NUM = "15"       # the built-in "Tasks" list
_TASK_TRASH_NUM = "3"

_TASK_PRIORITY_IN = {
    "high": "1", "高": "1", "1": "1",
    "normal": "5", "medium": "5", "正常": "5", "普通": "5", "中": "5", "5": "5",
    "low": "9", "低": "9", "9": "9",
}
_TASK_STATUS_IN = dict(_TASK_STATUS_ALIASES, **{
    "not-started": "NEED", "notstarted": "NEED", "need": "NEED", "未開始": "NEED",
    "inpr": "INPR", "進行中": "INPR",
    "comp": "COMP", "已完成": "COMP", "完成": "COMP",
    "延後": "DEFERRED", "延期": "DEFERRED",
    "等待他人": "WAITING", "等待中": "WAITING", "等待": "WAITING",
})
_TASK_STATUS_ZH = {"NEED": "未開始", "INPR": "進行中", "COMP": "已完成", "DEFERRED": "延後", "WAITING": "等待他人"}
_TASK_PRIORITY_ZH = {"high": "高", "normal": "正常", "low": "低"}


def _task_status_code(value) -> Optional[str]:
    if value is None:
        return None
    return _TASK_STATUS_IN.get(str(value).strip().lower())


def _task_priority_code(value) -> Optional[str]:
    if value is None:
        return None
    return _TASK_PRIORITY_IN.get(str(value).strip().lower())


def _task_folders(account: str, include_trash: bool = False) -> list:
    """Task lists; lists under Trash are left out unless include_trash (they still exist until emptied)."""
    allf = _get_account_folders(account)
    return [f for f in allf if f.get("view") == "task" and (include_trash or not _is_protected_folder(allf, f))]


def _resolve_task_folder(account: str, ref, folders: Optional[list] = None):
    """Task list by id, exact path, exact name, or a unique partial name. Returns (folder, error)."""
    folders = folders if folders is not None else _task_folders(account)
    if ref is None or not str(ref).strip():
        f = next((x for x in folders if _folder_num(x["id"]) == _TASK_DEFAULT_FOLDER_NUM), None)
        return (f, None) if f else (None, "The default 'Tasks' list was not found; pass folder.")
    ref_s = str(ref).strip()
    f = _resolve_folder_exact(folders, ref_s)
    if f:
        return f, None
    wanted = ref_s.lower()
    exact = [x for x in folders if x["name"].lower() == wanted]
    if len(exact) == 1:
        return exact[0], None
    part = exact or [x for x in folders if wanted in x["name"].lower() or wanted in x["path"].lower()]
    if len(part) == 1:
        return part[0], None
    return None, (f"Task list '{ref_s}' matched {len(part)} lists; pass the exact path or id. "
                  f"Lists: {', '.join(x['path'] for x in folders)}")


def _task_num(account: str, task_id, uuid: str = "") -> str:
    """Item number of a task id ('<uuid>:44692', '44692' or the invId form '44692-44691')."""
    raw = str(task_id or "").strip()
    if not raw:
        raise ValueError("task_id is required.")
    if ":" in raw and uuid and raw.split(":")[0] != uuid:
        raise ValueError(f"Task id '{raw}' belongs to a different mailbox than {account}.")
    num = _folder_num(raw).split("-")[0]
    if not num.isdigit():
        raise ValueError(f"Invalid task id '{raw}'.")
    return num


def _task_date(value, field: str):
    """'YYYY-MM-DD' (also '/' or MM/DD/YYYY) -> 'YYYYMMDD'; '' clears; None keeps."""
    if value is None:
        return None
    s = str(value).strip()
    if s == "" or s.lower() in ("none", "null", "clear"):
        return ""
    dt = _parse_search_date(s.replace("T", " ").split(" ")[0])
    if dt is None:
        raise ValueError(f"Invalid {field} '{value}'. Use YYYY-MM-DD.")
    return dt.strftime("%Y%m%d")


def _task_reminder(value, tz_name: str):
    """'YYYY-MM-DD HH:MM' local time -> UTC 'YYYYMMDDTHHMMSSZ'; '' clears; None keeps."""
    if value is None:
        return None
    s = str(value).strip()
    if s == "" or s.lower() in ("none", "null", "clear"):
        return ""
    from zoneinfo import ZoneInfo
    dt = _parse_appt_time(s, False)
    if dt is None:
        raise ValueError(f"Invalid reminder '{value}'. Use 'YYYY-MM-DD HH:MM'.")
    return dt.replace(tzinfo=ZoneInfo(tz_name)).astimezone(ZoneInfo("UTC")).strftime("%Y%m%dT%H%M%SZ")


def _ymd_to_iso(d: str) -> Optional[str]:
    d = str(d or "")[:8]
    return f"{d[:4]}-{d[4:6]}-{d[6:8]}" if len(d) == 8 and d.isdigit() else None


def _utc_to_local_iso(d: str, tz_name: str = "Asia/Taipei") -> Optional[str]:
    from zoneinfo import ZoneInfo
    try:
        dt = datetime.strptime(d, "%Y%m%dT%H%M%SZ").replace(tzinfo=ZoneInfo("UTC"))
        return dt.astimezone(ZoneInfo(tz_name)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return None


def _read_task(account: str, num: str) -> dict:
    """Everything a task holds, plus the raw values needed to rewrite it unchanged."""
    ns = 'urn:zimbraMail'
    root = query_zimbra_mail_api(f'<GetTaskRequest xmlns="{ns}" id="{num}" includeContent="1"/>', account)
    parse_zimbra_response(root, namespace=ns)
    task = root.find(f'.//{{{ns}}}task')
    if task is None:
        raise ValueError(f"Task {num} not found in {account}.")
    inv = task.find(f'{{{ns}}}inv')
    comp = inv.find(f'{{{ns}}}comp') if inv is not None else None
    if inv is None or comp is None:
        raise ValueError(f"Task {num} has no task data.")
    s_el, e_el = comp.find(f'{{{ns}}}s'), comp.find(f'{{{ns}}}e')
    desc_el, html_el = comp.find(f'{{{ns}}}desc'), comp.find(f'{{{ns}}}descHtml')
    reminder_utc = None
    for trig in comp.iter(f'{{{ns}}}abs'):
        reminder_utc = trig.get('d')
        break
    rel_reminder = next(iter(comp.iter(f'{{{ns}}}rel')), None) is not None
    attachments = []
    for mp in inv.iter(f'{{{ns}}}mp'):
        if mp.get('filename'):
            attachments.append({"part_id": mp.get('part', ''), "filename": mp.get('filename'),
                                "content_type": mp.get('ct', ''), "size_bytes": int(mp.get('s') or 0)})
    extra = []
    for xp in comp.findall(f'{{{ns}}}xprop'):
        params = "".join(f'<xparam name="{_xml_text(xa.get("name", ""))}" value="{_xml_text(xa.get("value", ""))}"/>'
                         for xa in xp.findall(f'{{{ns}}}xparam'))
        extra.append(f'<xprop name="{_xml_text(xp.get("name", ""))}" value="{_xml_text(xp.get("value", ""))}">{params}</xprop>')
    categories = [c.text for c in comp.findall(f'{{{ns}}}category') if c.text]
    extra += [f'<category>{_xml_text(c)}</category>' for c in categories]
    status = comp.get('status', 'NEED')
    prio = comp.get('priority', '5')
    prio_name = _PRIORITY_MAP.get(prio, "normal")
    full_id = task.get('id', num)
    return {
        "num": num,
        "id": full_id,
        # keep the mailbox uuid: in admin mode an unqualified id is looked up in the admin's own mailbox
        "inv_id": f"{full_id}-{_folder_num(inv.get('id'))}",
        "folder_num": _folder_num(task.get('l', '')),
        "subject": comp.get('name', ''),
        "location": comp.get('loc', ''),
        "priority": prio_name,
        "priority_zh": _TASK_PRIORITY_ZH.get(prio_name, ""),
        "priority_value": prio,
        "status": _ITEM_STATUS_MAP.get(status, status),
        "status_zh": _TASK_STATUS_ZH.get(status, ""),
        "status_code": status,
        "percent_complete": int(comp.get('percentComplete') or 0),
        "start_date": _ymd_to_iso(s_el.get('d')) if s_el is not None else None,
        "due_date": _ymd_to_iso(e_el.get('d')) if e_el is not None else None,
        "reminder": _utc_to_local_iso(reminder_utc) if reminder_utc else None,
        "reminder_utc": reminder_utc,
        "has_relative_reminder": rel_reminder,
        "notes": desc_el.text if desc_el is not None and desc_el.text else '',
        "notes_html": html_el.text if html_el is not None and html_el.text else '',
        "attachments": attachments,
        "created": _ms_to_iso(task.get('d') or comp.get('d')),
        "completed": _ms_to_iso(comp.get('completed')) if comp.get('completed', '').isdigit() else comp.get('completed') or None,
        "class": comp.get('class', 'PUB'),
        "recurring": comp.find(f'{{{ns}}}recur') is not None,
        "has_attendees": bool(comp.findall(f'{{{ns}}}at')),
        "tags": [x for x in (task.get('tn') or '').split(',') if x],
        "categories": categories,
        "x_props": {xp.get("name"): xp.get("value") for xp in comp.findall(f'{{{ns}}}xprop')},
        "url": comp.get('url', ''),
        "extra_xml": "".join(extra),
    }


def _task_public(t: dict, folders: list) -> dict:
    paths = {_folder_num(f["id"]): f["path"] for f in folders}
    keep = ("id", "subject", "location", "priority", "priority_zh", "status", "status_zh", "percent_complete",
            "start_date", "due_date", "reminder", "notes", "notes_html", "attachments", "created", "completed", "tags",
            "categories", "x_props")
    out = {k: t.get(k) for k in keep}
    out["folder"] = paths.get(t["folder_num"]) or ("Trash" if t["folder_num"] == _TASK_TRASH_NUM else t["folder_num"])
    out["folder_id"] = t["folder_num"]
    if t.get("has_relative_reminder") and not t.get("reminder"):
        out["reminder"] = "relative (set in another client)"
    if t.get("recurring"):
        out["recurring"] = True
    return out


_TASK_PROGRESS_TXT = re.compile(r'^\s*\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}\]')
_TASK_PROGRESS_HTML = re.compile(r'^\s*(?:<(?:p|div)\b[^>]*>\s*)+\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}\]', re.I)


def _split_outer_div(frag: str):
    """(open_tag, inner) when the whole fragment is one <div>..</div>, else None."""
    frag = (frag or '').strip()
    m = re.match(r'(?is)<div\b[^>]*>', frag)
    if not m or not re.search(r'(?is)</div\s*>$', frag):
        return None
    depth = 0
    for t in re.finditer(r'(?is)<(/?)div\b[^>]*>', frag):
        depth += -1 if t.group(1) else 1
        if depth == 0:
            if t.end() != len(frag):
                return None
            return m.group(0), frag[m.end():t.start()]
    return None


def _task_prepend_progress(txt: str, html_doc: str, line: str):
    """Insert one "[YYYY-MM-DD HH:MM] text" line at the top: newest first, one line each,
    a --- line (HTML <hr>) before the original notes the first time."""
    body = txt or ''
    if not body.strip():
        new_txt = line
    elif _TASK_PROGRESS_TXT.match(body):
        new_txt = f"{line}\n{body.lstrip()}"
    else:
        new_txt = f"{line}\n---\n{body}"
    new_html = html_doc
    if html_doc:
        frag = _html_fragment(html_doc)
        outer = _split_outer_div(frag)
        open_tag, inner = outer if outer else (
            '<div style="font-family: arial, helvetica, sans-serif; font-size: 12pt; color: #000000">', frag)
        p = f"<p>{_text_to_html(line)}</p>"
        plain = re.sub(r'(?is)<[^>]+>|&nbsp;', '', inner).strip()
        if not plain:
            inner = p
        elif _TASK_PROGRESS_HTML.match(inner):
            inner = p + inner.lstrip()
        else:
            inner = f"{p}<hr>{inner}"
        new_html = f"{open_tag}{inner}</div>"
    return new_txt, new_html


def _task_body_xml(notes: str, notes_html: str) -> str:
    """<desc>/<descHtml> for the comp and the matching MIME body for the message."""
    notes, notes_html = notes or '', notes_html or ''
    desc = f"<desc>{_xml_text(notes)}</desc>" if notes else ""
    if notes_html:
        frag = _html_fragment(notes_html)
        if _split_outer_div(frag) is None:
            frag = f'<div style="font-family: arial, helvetica, sans-serif; font-size: 12pt; color: #000000">{frag}</div>'
        doc = f'<html><body>{frag}</body></html>'
        desc += f"<descHtml>{_xml_text(doc)}</descHtml>"
        mime = (f'<mp ct="multipart/alternative"><mp ct="text/plain"><content>{_xml_text(notes)}</content></mp>'
                f'<mp ct="text/html"><content>{_xml_text(doc)}</content></mp></mp>')
    else:
        mime = f'<mp ct="text/plain"><content>{_xml_text(notes)}</content></mp>'
    return desc, mime


def _task_comp_xml(account: str, v: dict) -> str:
    """One task component from merged values."""
    loc = f' loc="{_xml_text(v["location"])}"' if v.get("location") else ' loc=""'
    s = f'<s d="{v["start"]}"/>' if v.get("start") else ""
    e = f'<e d="{v["due"]}"/>' if v.get("due") else ""
    alarm = ""
    if v.get("reminder_utc"):
        alarm = (f'<alarm action="DISPLAY"><trigger><abs d="{v["reminder_utc"]}"/></trigger>'
                 f'<desc>{_xml_text(v["subject"])}</desc></alarm>')
    desc, _ = _task_body_xml(v.get("notes"), v.get("notes_html"))
    return (f'<comp name="{_xml_text(v["subject"])}"{loc} priority="{v["priority"]}" '
            f'percentComplete="{int(v["percent"])}" status="{v["status"]}" allDay="1" class="{v.get("class", "PUB")}">'
            f'{s}{e}<or a="{_xml_text(account)}"/>{v.get("extra_xml", "")}{desc}{alarm}</comp>')


def _task_attach_xml(account: str, new: Optional[list], keep: list, inv_id: str):
    """<attach> for new uploads/message parts plus kept parts of the current version.
    Returns (xml, names). Uploading happens only here, so call it after dry-run checks."""
    aids, mps, names = [], [], []
    for a in keep:
        mps.append(f'<mp mid="{_xml_text(inv_id)}" part="{_xml_text(a["part_id"])}"/>')
        names.append(a["filename"])
    for att in new or []:
        if att.get('content_base64'):
            data = base64.b64decode(att['content_base64'])
            if len(data) > _BASE64_MAX:
                raise ValueError(f"{att.get('filename')} is over the {_BASE64_MAX} byte limit.")
            fname = os.path.basename(att.get('filename') or 'attachment.bin')
            aids.append(_upload_attachment(account, data, fname, att.get('content_type', '')))
            names.append(fname)
        elif att.get('msg_id') and att.get('part_id'):
            mps.append(f'<mp mid="{_xml_text(att["msg_id"])}" part="{_xml_text(att["part_id"])}"/>')
            names.append(f'{att["msg_id"]}#{att["part_id"]}')
        else:
            raise ValueError("Each attachment needs filename+content_base64, or msg_id+part_id.")
    if not aids and not mps:
        return "", names
    aid_attr = f' aid="{",".join(aids)}"' if aids else ""
    return f'<attach{aid_attr}>{"".join(mps)}</attach>', names


def _check_attachments_arg(attachments) -> Optional[str]:
    for att in attachments or []:
        if not isinstance(att, dict) or not (att.get('content_base64') or (att.get('msg_id') and att.get('part_id'))):
            return "Each attachment needs filename+content_base64, or msg_id+part_id."
    return None


def _status_percent(status: Optional[str], percent, cur_status: str, cur_percent: int):
    """Keep status and percent consistent the way Zimbra web does."""
    st = status or cur_status
    pc = int(percent) if percent is not None else cur_percent
    if status == "COMP" and percent is None:
        pc = 100
    elif percent is not None and int(percent) >= 100 and status is None:
        st = "COMP"
    elif status and status != "COMP" and percent is None and cur_percent >= 100:
        pc = 0
    return st, max(0, min(100, pc))


@mail_read_tool()
def listTaskFolders(account: str) -> str:
    """List an account's task lists (folders with view=task) with their task counts. Use the returned path or id as `folder` in the other task tools.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
    """
    try:
        folders = _task_folders(account)
        lists = [{"id": _folder_num(f["id"]), "name": f["name"], "path": f["path"], "task_count": f["count"],
                  "default": _folder_num(f["id"]) == _TASK_DEFAULT_FOLDER_NUM} for f in folders]
        return tool_response({"status": "success", "account": account, "task_lists": lists, "count": len(lists),
                              "display_message": f"{len(lists)} task lists in {account}"})
    except Exception as e:
        logger.error(f"Failed to list task folders: {e}")
        return tool_response({"status": "error", "message": f"Failed to list task folders: {e}"})


@mail_read_tool()
def createTaskFolder(account: str, name: str, parent: Optional[str] = None, dry_run: bool = False) -> str:
    """Create a task list (a folder with view=task). If a list with that name already exists under the parent, it is returned (created=false).

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        name: List name; '/' and emoji (4-byte characters, which Zimbra cannot store in names) are not allowed. Example: "客戶專案".
        parent: Exact path or id of an existing task list to nest under. Default: top level, next to "Tasks".
        dry_run: Only report what would be created. Default: false.
    """
    logger.info(f"createTaskFolder account={account} name={name} parent={parent} dry_run={dry_run}")
    try:
        name = str(name or "").strip()
        if not name:
            return tool_response({"status": "error", "message": "name is required."})
        if "/" in name:
            return tool_response({"status": "error", "message": "name must not contain '/'."})
        emoji_err = _non_bmp_name_error(name, "Task list")
        if emoji_err:
            return tool_response({"status": "error", "message": emoji_err})
        folders = _get_account_folders(account)
        if parent and str(parent).strip() not in ("", "/"):
            par = _resolve_folder_exact([f for f in folders if f.get("view") == "task"], parent)
            if par is None:
                return tool_response({"status": "error", "message": f"Parent task list '{parent}' not found "
                                      "(exact path or id). Use listTaskFolders."})
            par_num, child_path = _folder_num(par["id"]), f"{par['path']}/{name}"
        else:
            par_num, child_path = "1", name
        existing = next((f for f in folders if _norm_folder_path(f["path"]) == _norm_folder_path(child_path)), None)
        if existing:
            if existing.get("view") != "task":
                return tool_response({"status": "error", "message": f"'{existing['path']}' already exists as a "
                                      f"{existing.get('view') or 'mail'} folder."})
            return tool_response({"status": "success", "created": False, "id": _folder_num(existing["id"]),
                                  "path": existing["path"], "display_message": f"Task list '{existing['path']}' already exists"})
        if dry_run:
            return tool_response({"status": "dry_run", "created": False, "path": child_path,
                                  "display_message": f"Dry run: would create task list '{child_path}'"})
        root = query_zimbra_mail_api(f'<CreateFolderRequest xmlns="urn:zimbraMail"><folder name="{_xml_text(name)}" '
                                     f'l="{par_num}" view="task" fie="1"/></CreateFolderRequest>', account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        created = next((f for f in _get_account_folders(account)
                        if _norm_folder_path(f["path"]) == _norm_folder_path(child_path)), None)
        if created is None:
            return tool_response({"status": "error", "message": f"Zimbra accepted the request but '{child_path}' was not found on read-back."})
        _audit_write("createTaskFolder", account, {"folder_id": created["id"], "path": created["path"]})
        return tool_response({"status": "success", "created": True, "id": _folder_num(created["id"]), "path": created["path"],
                              "view": created.get("view"), "display_message": f"Created task list '{created['path']}'"})
    except Exception as e:
        logger.error(f"Failed to create task folder: {e}")
        return tool_response({"status": "error", "message": f"Failed to create task folder: {e}"})


@mail_read_tool()
def getTask(account: str, task_id: str) -> str:
    """Get one task in full: subject, location, priority, status, percent complete, start and due dates, reminder, notes (plain and HTML), attachments and task list.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        task_id: Task id from searchTasks or createTask. Example: "4ef3bd6d-...:44692" or "44692".
    """
    try:
        folders = _task_folders(account, include_trash=True)
        num = _task_num(account, task_id, _mailbox_uuid(folders))
        t = _read_task(account, num)
        return tool_response({"status": "success", "account": account, "task": _task_public(t, folders),
                              "display_message": f"Task '{t['subject']}' ({t['status']}, {t['percent_complete']}%)"})
    except Exception as e:
        logger.error(f"Failed to get task: {e}")
        return tool_response({"status": "error", "message": f"Failed to get task: {e}"})


@mail_read_tool()
def createTask(account: str,
               subject: str,
               location: Optional[str] = None,
               priority: str = "normal",
               folder: Optional[str] = None,
               status: str = "not-started",
               percent_complete: Optional[int] = None,
               start_date: Optional[str] = None,
               due_date: Optional[str] = None,
               reminder: Optional[str] = None,
               notes: Optional[str] = None,
               notes_html: Optional[str] = None,
               attachments: Optional[List[Dict[str, str]]] = None,
               timezone: str = "Asia/Taipei",
               allow_duplicate: bool = False,
               dry_run: bool = False,
               tags: Optional[Union[str, List[str]]] = None,
               tag_color: Optional[str] = None) -> str:
    """Create a task in a task list. Returns the task id and the task as read back from Zimbra.

    A task list that already holds an unfinished task with the same subject returns that task (status "exists") instead of creating a second one, so a retried call is safe; set allow_duplicate=true to create anyway.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        subject: Task subject. Example: "更新防火牆韌體".
        location: Location. Default: none.
        priority: "high"/"高", "normal"/"正常", "low"/"低". Default: "normal".
        folder: Task list name, path or id (see listTaskFolders). Default: the built-in "Tasks".
        status: "not-started"/"未開始", "in-progress"/"進行中", "completed"/"已完成", "deferred"/"延後", "waiting"/"等待他人". Default: "not-started".
        percent_complete: 0-100. Default: 0 (100 when status is completed; status becomes completed at 100).
        start_date: Start date "YYYY-MM-DD"; needs due_date (Zimbra drops a start date that has no due date). Default: none.
        due_date: Due date "YYYY-MM-DD". Default: none.
        reminder: Reminder date and time "YYYY-MM-DD HH:MM", local time in `timezone`. Default: none.
        notes: Notes, plain text. Default: none.
        notes_html: Notes as HTML (a fragment such as "<p>..</p><ul><li>..</li></ul>"); the plain text is taken from `notes` or converted from this. Default: none.
        attachments: Files to attach; each {"filename": "x.pdf", "content_base64": "..."} or {"msg_id": "...", "part_id": "2"} (a file from a message). Default: none.
        timezone: IANA time zone of `reminder`. Default: "Asia/Taipei".
        allow_duplicate: Create even if an unfinished task with the same subject is in the list. Default: false.
        dry_run: Only show what would be created. Default: false.
        tags: Tag names (list or comma-separated). Tags the account does not have yet are created. Example: ["報價", "PVE"]. Default: none.
        tag_color: Color for tags created here: blue, cyan, green, purple, red, yellow, pink, gray, orange (or 藍 青 綠 紫 紅 黃 粉紅 灰 橘), 0-9 or "#RRGGBB". Existing tags keep their color. Default: Zimbra's default color.
    """
    logger.info(f"createTask account={account} subject={subject} folder={folder} dry_run={dry_run}")
    try:
        if not subject or not str(subject).strip():
            return tool_response({"status": "error", "message": "subject is required."})
        subject = str(subject).strip()
        prio = _task_priority_code(priority or "normal")
        if prio is None:
            return tool_response({"status": "error", "message": f"Invalid priority '{priority}'. Use high, normal or low."})
        st = _task_status_code(status or "not-started")
        if st is None:
            return tool_response({"status": "error", "message": f"Invalid status '{status}'. Use not-started, in-progress, "
                                  "completed, deferred or waiting."})
        if percent_complete is not None and not 0 <= int(percent_complete) <= 100:
            return tool_response({"status": "error", "message": "percent_complete must be 0-100."})
        st, pc = _status_percent(st if status else None, percent_complete, st, 0)
        start = _task_date(start_date, "start_date") or ""
        due = _task_date(due_date, "due_date") or ""
        if start and due and due < start:
            return tool_response({"status": "error", "message": f"due_date ({due_date}) is before start_date ({start_date})."})
        if start and not due:
            return tool_response({"status": "error", "message": "Zimbra keeps a start date only together with a due date "
                                  "(a start date alone is dropped). Give due_date too, or leave start_date out."})
        rem = _task_reminder(reminder, timezone) or ""
        err = _check_attachments_arg(attachments)
        if err:
            return tool_response({"status": "error", "message": err})
        if notes_html and not notes:
            notes = _html_to_text(notes_html)
        tag_list = _tag_list_arg(tags) or []
        _, cerr = _tag_color_arg(tag_color)
        if cerr:
            return tool_response({"status": "error", "message": cerr})
        tag_names, tags_new, terr = _ensure_tags(account, tag_list, tag_color, dry_run=True) if tag_list else ([], [], None)
        if terr:
            return tool_response({"status": "error", "message": terr})

        folders = _task_folders(account)
        fol, ferr = _resolve_task_folder(account, folder, folders)
        if ferr:
            return tool_response({"status": "error", "message": ferr})
        fnum = _folder_num(fol["id"])

        if not allow_duplicate:
            root = query_zimbra_mail_api(f'<SearchRequest xmlns="urn:zimbraMail" types="task" limit="500">'
                                         f'<query>inid:{fnum}</query></SearchRequest>', account)
            parse_zimbra_response(root, namespace="urn:zimbraMail")
            for tk in root.iter('{urn:zimbraMail}task'):
                if tk.get('name', '').strip() == subject and tk.get('status') != 'COMP':
                    existing = _read_task(account, _folder_num(tk.get('id')))
                    return tool_response({"status": "exists", "message": "An unfinished task with the same subject is "
                                          "already in this list; not created. Pass allow_duplicate=true to create another.",
                                          "task": _task_public(existing, folders)})

        values = {"subject": subject, "location": location or "", "priority": prio, "status": st, "percent": pc,
                  "start": start, "due": due, "reminder_utc": rem, "notes": notes or "", "notes_html": notes_html or ""}
        preview = {"subject": subject, "folder": fol["path"], "priority": _PRIORITY_MAP.get(prio), "status":
                   _ITEM_STATUS_MAP.get(st), "percent_complete": pc, "start_date": _ymd_to_iso(start),
                   "due_date": _ymd_to_iso(due), "reminder": reminder or None, "location": location or None,
                   "notes_chars": len(notes or ""), "html": bool(notes_html),
                   "attachments": [a.get("filename") or f'{a.get("msg_id")}#{a.get("part_id")}' for a in attachments or []],
                   "tags": tag_names or None, "tags_to_create": tags_new or None}
        if dry_run:
            return tool_response({"status": "dry_run", "account": account, "would_create": preview,
                                  "display_message": f"Dry run: would create '{subject}' in {fol['path']}"})

        attach_xml, attached = _task_attach_xml(account, attachments, [], "")
        _, mime = _task_body_xml(values["notes"], values["notes_html"])
        soap = (f'<CreateTaskRequest xmlns="urn:zimbraMail"><m l="{fnum}"><inv>{_task_comp_xml(account, values)}</inv>'
                f'<su>{_xml_text(subject)}</su>{mime}{attach_xml}</m></CreateTaskRequest>')
        root = query_zimbra_mail_api(soap, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        resp = root.find('.//{urn:zimbraMail}CreateTaskResponse')
        new_id = resp.get('calItemId') if resp is not None else None
        if not new_id:
            return tool_response({"status": "error", "message": "Zimbra did not return a task id."})
        tag_err, tags_created = None, []
        if tag_names:
            try:
                tag_names, tags_created, tag_err = _ensure_tags(account, tag_names, tag_color, dry_run=False)
                if not tag_err:
                    _apply_task_tags(account, _folder_num(new_id), tag_names, [])
            except Exception as te:
                tag_err = str(te)
        t = _read_task(account, _folder_num(new_id))
        _audit_write("createTask", account, {"task_id": t["id"], "subject": subject, "folder": fol["path"],
                                             "attachments": attached or None, "tags": t["tags"] or None,
                                             "tags_created": tags_created or None})
        out = {"status": "success", "account": account, "task_id": t["id"], "task": _task_public(t, folders),
               "display_message": f"Created task '{subject}' in {fol['path']}"}
        if tags_created:
            out["tags_created"] = tags_created
        if tag_err:
            out.update({"status": "partial", "message": f"Task created, but tagging failed: {tag_err}"})
        return tool_response(out)
    except Exception as e:
        logger.error(f"Failed to create task: {e}")
        return tool_response({"status": "error", "message": f"Failed to create task: {e}"})


@mail_read_tool()
def updateTask(account: str,
               task_id: str,
               subject: Optional[str] = None,
               location: Optional[str] = None,
               priority: Optional[str] = None,
               folder: Optional[str] = None,
               status: Optional[str] = None,
               percent_complete: Optional[int] = None,
               start_date: Optional[str] = None,
               due_date: Optional[str] = None,
               reminder: Optional[str] = None,
               notes: Optional[str] = None,
               notes_html: Optional[str] = None,
               append_notes: Optional[str] = None,
               attachments: Optional[List[Dict[str, str]]] = None,
               remove_attachments: Optional[Union[str, List[str]]] = None,
               timezone: str = "Asia/Taipei",
               dry_run: bool = False,
               tags: Optional[Union[str, List[str]]] = None,
               add_tags: Optional[Union[str, List[str]]] = None,
               remove_tags: Optional[Union[str, List[str]]] = None,
               tag_color: Optional[str] = None) -> str:
    """Change a task. Only the arguments you pass change; everything else (including notes and attachments) is kept.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        task_id: Task id from searchTasks or createTask.
        subject, location: New values ("" clears location).
        priority: "high"/"高", "normal"/"正常", "low"/"低".
        folder: Move to this task list (name, path or id).
        status: "not-started"/"未開始", "in-progress"/"進行中", "completed"/"已完成", "deferred"/"延後", "waiting"/"等待他人". Completed sets 100% unless percent_complete is given.
        percent_complete: 0-100; 100 also sets status completed unless status is given.
        start_date, due_date: "YYYY-MM-DD"; "" removes the date. A start date needs a due date (Zimbra drops a start date alone).
        reminder: "YYYY-MM-DD HH:MM" local time in `timezone`; "" removes the reminder.
        notes: Replace the plain-text notes. With notes_html, replaces the HTML notes too.
        notes_html: Replace the notes with this HTML (plain text converted from it unless notes is given).
        append_notes: Progress note inserted at the top of the notes as "[YYYY-MM-DD HH:MM] text" (newest first, one line each; the first one adds a "---" line, <hr> in HTML, above the original notes). Applied after notes/notes_html.
        attachments: Files to add; each {"filename": "x.pdf", "content_base64": "..."} or {"msg_id": "...", "part_id": "2"}. Existing attachments are kept.
        remove_attachments: Filenames or part ids to remove, or "all".
        timezone: IANA time zone of `reminder` and of the append_notes timestamp. Default: "Asia/Taipei".
        dry_run: Show the changes without writing. Default: false.
        tags: Replace all of the task's tags with these names (list or comma-separated); "" or [] removes every tag.
        add_tags: Tag names to add, keeping the others. Tags the account does not have yet are created.
        remove_tags: Tag names to remove from the task (the tags themselves are kept in the account).
        tag_color: Color for tags created here (see createTask). Existing tags keep their color.
    """
    logger.info(f"updateTask account={account} task={task_id} dry_run={dry_run}")
    try:
        folders = _task_folders(account)
        num = _task_num(account, task_id, _mailbox_uuid(folders))
        cur = _read_task(account, num)
        if cur["recurring"]:
            return tool_response({"status": "error", "message": "This is a recurring task; change it in the Zimbra web client."})
        if cur["has_attendees"]:
            return tool_response({"status": "error", "message": "This task is assigned to other people; changing it "
                                  "would send them updates. Change it in the Zimbra web client."})

        prio = _task_priority_code(priority) if priority is not None else None
        if priority is not None and prio is None:
            return tool_response({"status": "error", "message": f"Invalid priority '{priority}'."})
        st_in = _task_status_code(status) if status is not None else None
        if status is not None and st_in is None:
            return tool_response({"status": "error", "message": f"Invalid status '{status}'."})
        if percent_complete is not None and not 0 <= int(percent_complete) <= 100:
            return tool_response({"status": "error", "message": "percent_complete must be 0-100."})
        st, pc = _status_percent(st_in, percent_complete, cur["status_code"], cur["percent_complete"])
        start = _task_date(start_date, "start_date")
        due = _task_date(due_date, "due_date")
        rem = _task_reminder(reminder, timezone)
        err = _check_attachments_arg(attachments)
        if err:
            return tool_response({"status": "error", "message": err})
        _, cerr = _tag_color_arg(tag_color)
        if cerr:
            return tool_response({"status": "error", "message": cerr})
        cur_tags = list(cur["tags"])
        target_tags = list(cur_tags)
        if tags is not None:
            target_tags = _tag_list_arg(tags) or []
        for x in _tag_list_arg(add_tags) or []:
            if x.lower() not in {y.lower() for y in target_tags}:
                target_tags.append(x)
        drop = {x.lower() for x in _tag_list_arg(remove_tags) or []}
        target_tags = [x for x in target_tags if x.lower() not in drop]
        tags_new = []
        if target_tags:
            target_tags, tags_new, terr = _ensure_tags(account, target_tags, tag_color, dry_run=True)
            if terr:
                return tool_response({"status": "error", "message": terr})
        cur_low = {x.lower() for x in cur_tags}
        tgt_low = {x.lower() for x in target_tags}
        tags_add = [x for x in target_tags if x.lower() not in cur_low]
        tags_remove = [x for x in cur_tags if x.lower() not in tgt_low]

        new_folder = None
        if folder is not None and str(folder).strip():
            new_folder, ferr = _resolve_task_folder(account, folder, folders)
            if ferr:
                return tool_response({"status": "error", "message": ferr})
            if _folder_num(new_folder["id"]) == cur["folder_num"]:
                new_folder = None

        txt, html_doc = cur["notes"], cur["notes_html"]
        if notes_html is not None:
            html_doc = notes_html
            txt = notes if notes is not None else _html_to_text(notes_html)
        elif notes is not None:
            txt, html_doc = notes, ""
        if append_notes and str(append_notes).strip():
            from zoneinfo import ZoneInfo
            stamp = datetime.now(ZoneInfo(timezone)).strftime("%Y-%m-%d %H:%M")
            line = f"[{stamp}] {' '.join(str(append_notes).split())}"
            txt, html_doc = _task_prepend_progress(txt, html_doc, line)

        rm = remove_attachments
        rm_all = isinstance(rm, str) and rm.strip().lower() == "all"
        rm_set = set() if rm_all or not rm else {x.strip() for x in (rm if isinstance(rm, list) else str(rm).split(",")) if x.strip()}
        keep = [] if rm_all else [a for a in cur["attachments"] if a["filename"] not in rm_set and a["part_id"] not in rm_set]
        removed = [a["filename"] for a in cur["attachments"] if a not in keep]

        values = {
            "subject": subject.strip() if subject is not None and subject.strip() else cur["subject"],
            "location": location if location is not None else cur["location"],
            "priority": prio or cur["priority_value"],
            "status": st, "percent": pc,
            "start": start if start is not None else (cur["start_date"] or "").replace("-", ""),
            "due": due if due is not None else (cur["due_date"] or "").replace("-", ""),
            "reminder_utc": rem if rem is not None else (cur["reminder_utc"] or ""),
            "notes": txt, "notes_html": html_doc, "class": cur["class"],
            "extra_xml": cur["extra_xml"],   # X-props and categories set by other clients are kept
        }
        if values["start"] and values["due"] and values["due"] < values["start"]:
            return tool_response({"status": "error", "message": "due_date would be before start_date."})
        if values["start"] and not values["due"]:
            return tool_response({"status": "error", "message": "Zimbra keeps a start date only together with a due date, "
                                  "so removing the due date would also drop the start date. Pass start_date=\"\" as well "
                                  "to remove both, or give a new due_date."})

        def show(k, v):
            return _ymd_to_iso(v) if k in ("start_date", "due_date") and v else v
        changes = {}
        for k, old, new in (("subject", cur["subject"], values["subject"]), ("location", cur["location"], values["location"]),
                            ("priority", cur["priority_value"], values["priority"]),
                            ("status", cur["status_code"], values["status"]),
                            ("percent_complete", cur["percent_complete"], values["percent"]),
                            ("start_date", (cur["start_date"] or "").replace("-", ""), values["start"]),
                            ("due_date", (cur["due_date"] or "").replace("-", ""), values["due"]),
                            ("reminder", cur["reminder_utc"] or "", values["reminder_utc"])):
            if str(old) != str(new):
                if k == "priority":
                    old, new = _PRIORITY_MAP.get(str(old), old), _PRIORITY_MAP.get(str(new), new)
                if k == "status":
                    old, new = _ITEM_STATUS_MAP.get(old, old), _ITEM_STATUS_MAP.get(new, new)
                if k == "reminder":
                    old, new = _utc_to_local_iso(old, timezone) if old else None, _utc_to_local_iso(new, timezone) if new else None
                changes[k] = {"from": show(k, old) or None, "to": show(k, new) or None}
        if txt != cur["notes"] or (html_doc or "") != (cur["notes_html"] or ""):
            changes["notes"] = {"from_chars": len(cur["notes"]), "to_chars": len(txt),
                                "prepended": f"[..] {str(append_notes).strip()}" if append_notes else None}
        if attachments:
            changes["attachments_added"] = [a.get("filename") or f'{a.get("msg_id")}#{a.get("part_id")}' for a in attachments]
        if removed:
            changes["attachments_removed"] = removed
        if new_folder:
            paths = {_folder_num(f["id"]): f["path"] for f in folders}
            changes["folder"] = {"from": paths.get(cur["folder_num"], cur["folder_num"]), "to": new_folder["path"]}
        if tags_add or tags_remove:
            changes["tags"] = {"from": cur_tags, "to": target_tags, "added": tags_add or None,
                               "removed": tags_remove or None, "tags_to_create": tags_new or None}
        if not changes:
            return tool_response({"status": "unchanged", "message": "Nothing to change.", "task": _task_public(cur, folders)})
        if dry_run:
            return tool_response({"status": "dry_run", "account": account, "task_id": cur["id"],
                                  "subject": cur["subject"], "changes": changes})

        content_change = any(k not in ("folder", "tags") for k in changes)
        if content_change:
            attach_xml, _ = _task_attach_xml(account, attachments, keep, cur["inv_id"])
            _, mime = _task_body_xml(values["notes"], values["notes_html"])
            soap = (f'<ModifyTaskRequest xmlns="urn:zimbraMail" id="{cur["inv_id"]}" comp="0"><m><inv>'
                    f'{_task_comp_xml(account, values)}</inv><su>{_xml_text(values["subject"])}</su>{mime}{attach_xml}'
                    f'</m></ModifyTaskRequest>')
            root = query_zimbra_mail_api(soap, account)
            parse_zimbra_response(root, namespace="urn:zimbraMail")
        if new_folder:
            root = query_zimbra_mail_api(f'<ItemActionRequest xmlns="urn:zimbraMail"><action op="move" id="{num}" '
                                         f'l="{_folder_num(new_folder["id"])}"/></ItemActionRequest>', account)
            parse_zimbra_response(root, namespace="urn:zimbraMail")
        if "tags" in changes:
            _, created_now, terr = _ensure_tags(account, tags_add, tag_color, dry_run=False) if tags_add else ([], [], None)
            if terr:
                return tool_response({"status": "error", "message": f"Other changes were saved, but tagging failed: {terr}"})
            changes["tags"]["tags_to_create"] = None
            if created_now:
                changes["tags"]["tags_created"] = created_now
            _apply_task_tags(account, num, tags_add, tags_remove)
        t = _read_task(account, num)
        _audit_write("updateTask", account, {"task_id": t["id"], "subject": t["subject"], "changes": changes})
        return tool_response({"status": "success", "account": account, "changes": changes,
                              "task": _task_public(t, _task_folders(account) if new_folder else folders),
                              "display_message": f"Updated task '{t['subject']}': {', '.join(changes)}"})
    except Exception as e:
        logger.error(f"Failed to update task: {e}")
        return tool_response({"status": "error", "message": f"Failed to update task: {e}"})


def _task_ids_arg(task_ids) -> list:
    ids = task_ids if isinstance(task_ids, list) else str(task_ids or "").split(",")
    return [str(i).strip() for i in ids if str(i).strip()]


@mail_read_tool()
def moveTask(account: str, task_ids: Union[str, List[str]], folder: str, dry_run: bool = False) -> str:
    """Move one or more tasks to another task list.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        task_ids: Task id, comma-separated ids, or a list (from searchTasks / createTask).
        folder: Target task list name, path or id (see listTaskFolders).
        dry_run: Only show what would be moved. Default: false.
    """
    try:
        ids = _task_ids_arg(task_ids)
        if not ids:
            return tool_response({"status": "error", "message": "task_ids is required."})
        if len(ids) > 200:
            return tool_response({"status": "error", "message": "At most 200 tasks per call."})
        target, ferr = _resolve_task_folder(account, folder, _task_folders(account))
        if ferr:
            return tool_response({"status": "error", "message": ferr})
        folders = _task_folders(account, include_trash=True)
        uuid = _mailbox_uuid(folders)
        tasks = [_read_task(account, _task_num(account, i, uuid)) for i in ids]
        paths = {_folder_num(f["id"]): f["path"] for f in folders}
        brief = [{"id": t["id"], "subject": t["subject"], "from": paths.get(t["folder_num"], t["folder_num"])} for t in tasks]
        if dry_run:
            return tool_response({"status": "dry_run", "to": target["path"], "tasks": brief,
                                  "display_message": f"Dry run: would move {len(tasks)} task(s) to {target['path']}"})
        tnum = _folder_num(target["id"])
        root = query_zimbra_mail_api(f'<ItemActionRequest xmlns="urn:zimbraMail"><action op="move" '
                                     f'id="{",".join(t["num"] for t in tasks)}" l="{tnum}"/></ItemActionRequest>', account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        moved = [t for t in (_read_task(account, x["num"]) for x in tasks) if t["folder_num"] == tnum]
        _audit_write("moveTask", account, {"to": target["path"], "tasks": brief})
        return tool_response({"status": "success" if len(moved) == len(tasks) else "partial", "to": target["path"],
                              "moved": len(moved), "requested": len(tasks), "tasks": brief,
                              "display_message": f"Moved {len(moved)} of {len(tasks)} task(s) to {target['path']}"})
    except Exception as e:
        logger.error(f"Failed to move task: {e}")
        return tool_response({"status": "error", "message": f"Failed to move task: {e}"})


@mail_read_tool()
def deleteTask(account: str, task_ids: Union[str, List[str]], dry_run: bool = True) -> str:
    """Move one or more tasks to Trash (recoverable from Trash in the Zimbra web client). Without dry_run=false only lists what would be removed.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        task_ids: Task id, comma-separated ids, or a list (from searchTasks / createTask).
        dry_run: true lists the tasks only; pass false to move them to Trash. Default: true.
    """
    try:
        ids = _task_ids_arg(task_ids)
        if not ids:
            return tool_response({"status": "error", "message": "task_ids is required."})
        if len(ids) > 200:
            return tool_response({"status": "error", "message": "At most 200 tasks per call."})
        folders = _task_folders(account, include_trash=True)
        uuid = _mailbox_uuid(folders)
        tasks = [_read_task(account, _task_num(account, i, uuid)) for i in ids]
        paths = {_folder_num(f["id"]): f["path"] for f in folders}
        brief = [{"id": t["id"], "subject": t["subject"], "status": t["status"],
                  "folder": paths.get(t["folder_num"], t["folder_num"])} for t in tasks]
        if dry_run:
            return tool_response({"status": "dry_run", "tasks": brief, "next_step": "Pass dry_run=false to move them to Trash.",
                                  "display_message": f"Dry run: would move {len(tasks)} task(s) to Trash"})
        root = query_zimbra_mail_api(f'<ItemActionRequest xmlns="urn:zimbraMail"><action op="trash" '
                                     f'id="{",".join(t["num"] for t in tasks)}"/></ItemActionRequest>', account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        trashed = 0
        for t in tasks:
            try:
                if _read_task(account, t["num"])["folder_num"] == _TASK_TRASH_NUM:
                    trashed += 1
            except Exception:
                pass
        _audit_write("deleteTask", account, {"op": "trash", "tasks": brief})
        return tool_response({"status": "success" if trashed == len(tasks) else "partial", "trashed": trashed,
                              "requested": len(tasks), "tasks": brief,
                              "display_message": f"Moved {trashed} of {len(tasks)} task(s) to Trash"})
    except Exception as e:
        logger.error(f"Failed to delete task: {e}")
        return tool_response({"status": "error", "message": f"Failed to delete task: {e}"})


# ======================= v1.18.0: tags =======================
# Zimbra tags are per mailbox; the kanban add-on and the web client read the same tags.
_TAG_COLORS = ["default", "blue", "cyan", "green", "purple", "red", "yellow", "pink", "gray", "orange"]
_TAG_COLORS_ZH = ["預設", "藍", "青", "綠", "紫", "紅", "黃", "粉紅", "灰", "橘"]
_TAG_COLOR_IN = {name: str(i) for i, name in enumerate(_TAG_COLORS)}
_TAG_COLOR_IN.update({name: str(i) for i, name in enumerate(_TAG_COLORS_ZH)})
_TAG_COLOR_IN.update({str(i): str(i) for i in range(10)})
_TAG_COLOR_IN.update({"grey": "8", "灰色": "8", "橙": "9", "橘色": "9", "橙色": "9", "藍色": "1", "青色": "2",
                      "綠色": "3", "紫色": "4", "紅色": "5", "黃色": "6", "粉紅色": "7", "粉": "7"})


def _tag_color_arg(color):
    """(xml attribute, error) for a tag color given as a name, 0-9 or #RRGGBB."""
    if color is None or not str(color).strip():
        return "", None
    c = str(color).strip().lower()
    if re.fullmatch(r'#[0-9a-f]{6}', c):
        return f' rgb="{c.upper()}"', None
    if c in _TAG_COLOR_IN:
        return f' color="{_TAG_COLOR_IN[c]}"', None
    return "", (f"Invalid color '{color}'. Use blue, cyan, green, purple, red, yellow, pink, gray, orange "
                "(藍 青 綠 紫 紅 黃 粉紅 灰 橘), 0-9, or #RRGGBB.")


def _tag_list_arg(tags) -> Optional[list]:
    """Tag names from a list or comma-separated string, trimmed, without case-insensitive duplicates."""
    if tags is None:
        return None
    items = tags if isinstance(tags, list) else str(tags).split(",")
    out, seen = [], set()
    for x in items:
        x = str(x).strip()
        if x and x.lower() not in seen:
            seen.add(x.lower())
            out.append(x)
    return out


def _tag_name_error(name: str) -> Optional[str]:
    if len(name) > 128:
        return f"Tag name '{name[:30]}..' is longer than 128 characters."
    if any(c in name for c in ',:"\\/') or any(ord(c) < 32 for c in name):
        return f"Tag name '{name}' must not contain , : \" \\ / or control characters."
    return _non_bmp_name_error(name, "Tag")


def _get_tags(account: str) -> list:
    ns = "urn:zimbraMail"
    root = query_zimbra_mail_api(f'<GetTagRequest xmlns="{ns}"/>', account)
    parse_zimbra_response(root, namespace=ns)
    out = []
    for t in root.iter(f'{{{ns}}}tag'):
        col, rgb = t.get('color'), t.get('rgb')
        idx = int(col) if col and col.isdigit() and int(col) < len(_TAG_COLORS) else (None if rgb else 0)
        out.append({"id": _folder_num(t.get('id', '')), "name": t.get('name', ''),
                    "color": _TAG_COLORS[idx] if idx is not None else rgb,
                    "color_zh": _TAG_COLORS_ZH[idx] if idx is not None else None,
                    "rgb": rgb, "item_count": int(t.get('n') or 0), "unread": int(t.get('u') or 0)})
    return sorted(out, key=lambda x: x["name"].lower())


def _ensure_tags(account: str, names: list, color, dry_run: bool):
    """(names as stored in Zimbra, names created/to create, error). Existing tags match case-insensitively."""
    cattr, cerr = _tag_color_arg(color)
    if cerr:
        return None, None, cerr
    for n in names:
        err = _tag_name_error(n)
        if err:
            return None, None, err
    existing = {t["name"].lower(): t["name"] for t in _get_tags(account)}
    resolved, missing = [], []
    for n in names:
        if n.lower() in existing:
            resolved.append(existing[n.lower()])
        else:
            resolved.append(n)
            missing.append(n)
    if missing and not dry_run:
        for n in missing:
            root = query_zimbra_mail_api(f'<CreateTagRequest xmlns="urn:zimbraMail"><tag name="{_xml_text(n)}"{cattr}/>'
                                         f'</CreateTagRequest>', account)
            parse_zimbra_response(root, namespace="urn:zimbraMail")
        _audit_write("createTag", account, {"tags": missing, "color": color or None})
    return resolved, missing, None


def _apply_task_tags(account: str, num: str, add: list, remove: list):
    for op, names in (("tag", add), ("!tag", remove)):
        for n in names or []:
            root = query_zimbra_mail_api(f'<ItemActionRequest xmlns="urn:zimbraMail"><action op="{op}" id="{num}" '
                                         f'tn="{_xml_text(n)}"/></ItemActionRequest>', account)
            parse_zimbra_response(root, namespace="urn:zimbraMail")


@mail_read_tool()
def listTags(account: str) -> str:
    """List the account's tags with their colors and how many items carry each. The same tags show in the Zimbra web client and the kanban add-on.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
    """
    try:
        tags = _get_tags(account)
        return tool_response({"status": "success", "account": account, "tags": tags, "count": len(tags),
                              "display_message": f"{len(tags)} tags in {account}"})
    except Exception as e:
        logger.error(f"Failed to list tags: {e}")
        return tool_response({"status": "error", "message": f"Failed to list tags: {e}"})


@mail_read_tool()
def createTag(account: str, name: str, color: Optional[str] = None, dry_run: bool = False) -> str:
    """Create a tag. If a tag with that name already exists (case-insensitive) it is returned unchanged (created=false).

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        name: Tag name; no , : " \\ / and no emoji (Zimbra cannot store 4-byte characters in names). Example: "報價".
        color: blue, cyan, green, purple, red, yellow, pink, gray, orange (or 藍 青 綠 紫 紅 黃 粉紅 灰 橘), 0-9 or "#RRGGBB". Default: Zimbra's default color.
        dry_run: Only report what would be created. Default: false.
    """
    logger.info(f"createTag account={account} name={name} color={color} dry_run={dry_run}")
    try:
        name = str(name or "").strip()
        if not name:
            return tool_response({"status": "error", "message": "name is required."})
        err = _tag_name_error(name)
        if err:
            return tool_response({"status": "error", "message": err})
        cattr, cerr = _tag_color_arg(color)
        if cerr:
            return tool_response({"status": "error", "message": cerr})
        existing = next((t for t in _get_tags(account) if t["name"].lower() == name.lower()), None)
        if existing:
            out = {"status": "success", "created": False, "tag": existing,
                   "display_message": f"Tag '{existing['name']}' already exists"}
            if color:
                out["note"] = "The existing tag keeps its color; change it in the Zimbra web client or the kanban add-on."
            return tool_response(out)
        if dry_run:
            return tool_response({"status": "dry_run", "created": False, "name": name, "color": color or "default",
                                  "display_message": f"Dry run: would create tag '{name}'"})
        _, created, terr = _ensure_tags(account, [name], color, dry_run=False)
        if terr:
            return tool_response({"status": "error", "message": terr})
        tag = next((t for t in _get_tags(account) if t["name"].lower() == name.lower()), None)
        if tag is None:
            return tool_response({"status": "error", "message": f"Zimbra accepted the request but tag '{name}' was not found on read-back."})
        return tool_response({"status": "success", "created": True, "tag": tag,
                              "display_message": f"Created tag '{tag['name']}' ({tag['color']})"})
    except Exception as e:
        logger.error(f"Failed to create tag: {e}")
        return tool_response({"status": "error", "message": f"Failed to create tag: {e}"})


_HTML_QUOTE_STYLE = "border-left:2px solid #1010FF;margin-left:5px;padding-left:5px;color:#000;"


def _html_fragment(src: str) -> str:
    """Inner part of <body> when given a whole HTML document; scripts removed."""
    if not src:
        return ''
    m = re.search(r'(?is)<body[^>]*>(.*)</body>', src)
    frag = m.group(1) if m else src
    frag = re.sub(r'(?is)<(script|head|title)[^>]*>.*?</\1>', '', frag)
    frag = re.sub(r'(?is)</?(html|body|meta)[^>]*>', '', frag)
    return frag.strip()


def _text_to_html(text: str) -> str:
    return _html.escape(text or '').replace('\r\n', '\n').replace('\n', '<br>')


def _get_default_signature(account: str, for_reply: bool) -> Optional[Dict[str, str]]:
    """The account's default signature: {"name", "html", "text"}, or None when none is set.

    Replies/forwards use zimbraPrefForwardReplySignatureId when set, else the default one.
    """
    ns_acc = 'urn:zimbraAccount'
    root = query_zimbra_mail_api(
        '<GetPrefsRequest xmlns="urn:zimbraAccount"><pref name="zimbraPrefDefaultSignatureId"/>'
        '<pref name="zimbraPrefForwardReplySignatureId"/></GetPrefsRequest>', account)
    parse_zimbra_response(root, namespace=ns_acc)
    prefs = {e.get('name'): (e.text or '').strip() for e in root.iter(f'{{{ns_acc}}}pref')}
    sig_id = (prefs.get('zimbraPrefForwardReplySignatureId') if for_reply else '') or \
        prefs.get('zimbraPrefDefaultSignatureId', '')
    if not sig_id:
        return None
    root = query_zimbra_mail_api('<GetSignaturesRequest xmlns="urn:zimbraAccount"/>', account)
    parse_zimbra_response(root, namespace=ns_acc)
    for sig in root.iter(f'{{{ns_acc}}}signature'):
        if sig.get('id') != sig_id:
            continue
        out = {"name": sig.get('name', ''), "html": '', "text": ''}
        for c in sig.findall(f'{{{ns_acc}}}content'):
            if c.get('type') == 'text/html':
                out["html"] = c.text or ''
            elif c.get('type') == 'text/plain':
                out["text"] = c.text or ''
        if not out["html"] and not out["text"]:
            return None
        if not out["text"]:
            out["text"] = _html_to_text(out["html"])
        if not out["html"]:
            out["html"] = _text_to_html(out["text"])
        return out
    return None


_DRAFTS_FOLDER_NUM = "6"


def _read_draft(account: str, draft_id: str) -> dict:
    """Read one message of `account` and say whether it is a draft in Drafts.

    Only the number after the mailbox uuid is sent, so the lookup stays inside `account`'s
    mailbox; a uuid prefix that names another mailbox is refused.
    """
    raw = str(draft_id or "").strip()
    num = _folder_num(raw)
    if not num.isdigit():
        return {"error": f"Invalid draft id '{raw}'."}
    ns = '{urn:zimbraMail}'
    try:
        r = query_zimbra_mail_api(f'<GetMsgRequest xmlns="urn:zimbraMail"><m id="{num}"/></GetMsgRequest>', account)
        parse_zimbra_response(r, namespace="urn:zimbraMail")
    except Exception as e:
        return {"error": f"Draft {raw} not found in {account}: {e}"}
    m = r.find(f'.//{ns}m')
    if m is None:
        return {"error": f"Draft {raw} not found in {account}."}
    full_id = m.get('id', num)
    if ":" in raw and ":" in full_id and raw.split(":")[0] != full_id.split(":")[0]:
        return {"error": f"Draft id '{raw}' belongs to a different mailbox than {account}."}
    su = m.find(f'{ns}su')
    attachments = []

    def walk(el):
        for mp in el.findall(f'{ns}mp'):
            if mp.get('filename'):
                attachments.append({"part_id": mp.get('part', ''), "filename": mp.get('filename')})
            walk(mp)
    walk(m)
    flags = m.get('f', '')
    folder_num = _folder_num(m.get('l', ''))
    return {"num": num, "id": full_id, "folder_num": folder_num, "is_draft": 'd' in flags,
            "in_drafts": folder_num == _DRAFTS_FOLDER_NUM,
            "subject": su.text if su is not None and su.text else "",
            "to": [e.get('a', '') for e in m.findall(f'{ns}e') if e.get('t') == 't'],
            "origid": m.get('origid') or None, "rt": m.get('rt') or None, "attachments": attachments}


def _not_a_draft_reason(d: dict) -> Optional[str]:
    if d.get("error"):
        return d["error"]
    if not d["is_draft"] or not d["in_drafts"]:
        return (f"Message {d['id']} ('{d['subject']}') is not a draft in the Drafts folder; "
                "only drafts in Drafts can be changed or deleted.")
    return None


@_tool()
def saveDraft(account: str,
              to: Union[str, List[str]],
              subject: str,
              body: Optional[str] = None,
              cc: Optional[Union[str, List[str]]] = None,
              bcc: Optional[Union[str, List[str]]] = None,
              reply_to_msg_id: Optional[str] = None,
              is_forward: bool = False,
              attachments: Optional[List[Dict[str, str]]] = None,
              body_html: Optional[str] = None,
              include_signature: bool = False,
              draft_id: Optional[str] = None) -> str:
    """Save a new email or a reply/forward as draft, or replace an existing draft (draft_id). When replying, original message is auto-quoted.

    Without body_html the draft is plain text (HTML tags in `body` show up literally).
    With body_html the draft is HTML (multipart/alternative: text/html from body_html,
    text/plain from `body` or converted from body_html); a reply/forward then quotes the
    original as HTML in a blockquote under a From/Date/Subject header, like Zimbra web.

    Args:
        account: Sender account email. Example: "user@example.com".
        to: Recipient email(s), comma-separated. Example: "a@example.com" or "a@example.com,b@example.com".
        subject: Email subject. For replies, add "Re: " prefix. Example: "Re: Meeting Tomorrow".
        body: Your reply/new message text only. Do NOT include quoted original — it is auto-appended for replies. Optional when body_html is given.
        cc: CC recipient(s), comma-separated. Example: "manager@example.com". Default: none.
        bcc: BCC recipient(s), comma-separated. Example: "archive@example.com". Default: none.
        reply_to_msg_id: Original message ID to reply to (from searchMail "id" field). Original message auto-quoted. Example: "894727". Default: none (new email).
        is_forward: Set true if forwarding instead of replying. Only used with reply_to_msg_id. Default: false.
        attachments: Files to attach. Each item is either {"filename": "x.pdf", "content_base64": "..."}
            or {"msg_id": "...", "part_id": "2"} to attach a file from another message. Default: none.
        body_html: Your new message as HTML (a fragment such as "<p>Hi</p><ul><li>..</li></ul>").
            Do NOT include the quoted original or the signature. Default: none (plain-text draft).
        include_signature: Insert the account's default Zimbra signature (for replies/forwards the
            "reply/forward" signature when one is set) between your text and the quoted original.
            Default: false (no signature). If the account has no signature, the draft is saved
            without one and the result says signature=null.
        draft_id: Replace this existing draft instead of creating a new one (id from saveDraft
            or listDrafts). Only drafts in the Drafts folder can be replaced. The whole draft is
            rewritten, so pass every field to keep (to, cc, bcc, subject, body). Carried over
            unless given again: the reply/forward link (the original is quoted again) and the
            attachments (attachments=[] removes them). Default: none (new draft).

    Nothing is sent: the draft appears in Drafts for a person to check and send. `to`, `cc`
    and `bcc` accept a comma-separated string or a list.
    """
    logger.info(f"Saving draft: account={account}, to={to}, subject={subject}, reply_to={reply_to_msg_id}, "
                f"html={bool(body_html)}, signature={include_signature}, draft_id={draft_id}")

    existing = None
    if draft_id is not None and str(draft_id).strip():
        existing = _read_draft(account, draft_id)
        reason = _not_a_draft_reason(existing)
        if reason:
            return tool_response({"status": "error", "message": reason})
        if not reply_to_msg_id and existing["origid"] and existing["rt"] in ("r", "w"):
            reply_to_msg_id = existing["origid"]
            is_forward = existing["rt"] == "w"

    if not (body and body.strip()) and not (body_html and body_html.strip()):
        return tool_response({"status": "error", "message": "Give body (plain text) or body_html (HTML)."})
    is_html = bool(body_html and body_html.strip())

    def _addr_list(v):
        if not v:
            return []
        items = v if isinstance(v, (list, tuple)) else str(v).split(',')
        return [str(x).strip() for x in items if str(x).strip()]
    to, cc, bcc = ','.join(_addr_list(to)), ','.join(_addr_list(cc)), ','.join(_addr_list(bcc))

    try:
        # Build recipient elements
        recipients = ""
        for t, addrs in (("t", to), ("c", cc), ("b", bcc)):
            for addr in addrs.split(','):
                addr = addr.strip()
                if addr:
                    recipients += f'<e t="{t}" a="{_xml_text(addr)}"/>\n'
        recipients += f'<e t="f" a="{_xml_text(account)}"/>'

        text_part = body if (body and body.strip()) else ''
        html_part = _html_fragment(body_html) if is_html else ''
        if is_html and not text_part:
            text_part = _html_to_text(html_part)

        # Signature goes between the new text and the quoted original
        signature = None
        if include_signature:
            try:
                signature = _get_default_signature(account, bool(reply_to_msg_id))
            except Exception as sig_err:
                logger.warning(f"Failed to read signature: {sig_err}")
                signature = None
            if signature:
                text_part = text_part.rstrip('\n') + "\n\n" + signature["text"].strip('\n')
                html_part = html_part + '<br><div class="jt-signature">' + _html_fragment(signature["html"]) + '</div>'

        # Build message attributes for reply/forward
        msg_attrs = ""
        quoted = False
        if reply_to_msg_id:
            reply_type = "w" if is_forward else "r"
            msg_attrs = f'origid="{_xml_text(reply_to_msg_id)}" rt="{reply_type}"'

            # Auto-quote original message for reply/forward
            try:
                orig_detail = json.loads(getMailDetail(account, reply_to_msg_id, include_html=is_html))
                if orig_detail.get("status") == "success":
                    orig_msg = orig_detail.get("message", {})

                    def _fmt_addrs(lst):
                        out = []
                        for a in lst or []:
                            if isinstance(a, dict):
                                disp, addr = a.get('display', ''), a.get('address', '')
                                out.append(f"{disp} <{addr}>".strip() if addr else disp)
                            else:
                                out.append(str(a))
                        return ', '.join(x for x in out if x)
                    orig_from = _fmt_addrs(orig_msg.get("from", []))
                    orig_to = _fmt_addrs(orig_msg.get("to", []))
                    orig_cc = _fmt_addrs(orig_msg.get("cc", []))
                    orig_date = orig_msg.get("date", "")
                    orig_subject = orig_msg.get("subject", "")
                    orig_body = orig_msg.get("body_text", "")

                    quoted_text = '\n'.join(f'> {line}' for line in orig_body.split('\n'))
                    if is_forward:
                        text_part += (
                            f"\n\n---------- Forwarded message ----------\n"
                            f"From: {orig_from}\n"
                            f"Date: {orig_date}\n"
                            f"Subject: {orig_subject}\n\n"
                            f"{orig_body}"
                        )
                    else:
                        text_part += f"\n\nOn {orig_date}, {orig_from} wrote:\n{quoted_text}"

                    if is_html:
                        orig_html = _html_fragment(orig_msg.get("body_html") or '') or _text_to_html(orig_body)
                        e = _html.escape
                        hdr = [f"<b>From: </b>{e(orig_from)}"]
                        if orig_to:
                            hdr.append(f"<b>To: </b>{e(orig_to)}")
                        if orig_cc:
                            hdr.append(f"<b>Cc: </b>{e(orig_cc)}")
                        hdr += [f"<b>Sent: </b>{e(str(orig_date))}", f"<b>Subject: </b>{e(orig_subject)}"]
                        header_html = ('<div style="color:#000;font-weight:normal;font-style:normal;'
                                       'text-decoration:none;font-family:Helvetica,Arial,sans-serif;font-size:12pt;">'
                                       + '<br>'.join(hdr) + '</div><br>')
                        if is_forward:
                            html_part += ('<br><div>---------- Forwarded message ----------</div>'
                                          + header_html + f'<div data-marker="__QUOTED_TEXT__">{orig_html}</div>')
                        else:
                            html_part += ('<br><hr id="zwchr">' + header_html
                                          + f'<blockquote style="{_HTML_QUOTE_STYLE}" data-marker="__QUOTED_TEXT__">'
                                          + orig_html + '</blockquote>')
                    quoted = True
            except Exception as quote_err:
                logger.warning(f"Failed to auto-quote original message: {quote_err}")
                # Continue without quote — still save the draft

        subject_escaped = _xml_text(subject)
        if is_html:
            html_doc = ('<html><body><div style="font-family: arial, helvetica, sans-serif; font-size: 12pt; '
                        f'color: #000000">{html_part}</div></body></html>')
            mime_xml = (f'<mp ct="multipart/alternative">'
                        f'<mp ct="text/plain"><content>{_xml_text(text_part)}</content></mp>'
                        f'<mp ct="text/html"><content>{_xml_text(html_doc)}</content></mp>'
                        f'</mp>')
        else:
            mime_xml = f'<mp ct="text/plain"><content>{_xml_text(text_part)}</content></mp>'

        attach_xml = ''
        attached = []
        kept_attachments = []
        if existing and attachments is None and existing["attachments"]:
            mps = []
            for a in existing["attachments"]:
                mps.append(f'<mp mid="{_xml_text(existing["id"])}" part="{_xml_text(a["part_id"])}"/>')
                kept_attachments.append(a["filename"])
            attach_xml = f'<attach>{"".join(mps)}</attach>'
            attached = list(kept_attachments)
        if attachments:
            aids, mps = [], []
            for att in attachments:
                if att.get('content_base64'):
                    data = base64.b64decode(att['content_base64'])
                    fname = os.path.basename(att.get('filename') or 'attachment.bin')
                    aids.append(_upload_attachment(account, data, fname, att.get('content_type', '')))
                    attached.append(fname)
                elif att.get('msg_id') and att.get('part_id'):
                    mps.append(f'<mp mid="{_xml_text(att["msg_id"])}" part="{_xml_text(att["part_id"])}"/>')
                    attached.append(f'{att["msg_id"]}#{att["part_id"]}')
                else:
                    return tool_response({"status": "error", "message":
                                          "Each attachment needs filename+content_base64, or msg_id+part_id."})
            attach_xml = f'<attach{" aid=" + chr(34) + ",".join(aids) + chr(34) if aids else ""}>{"".join(mps)}</attach>'

        # With <attach>, Zimbra wraps the body (text, or the multipart/alternative) and the
        # files in multipart/mixed itself.
        if existing:
            msg_attrs = f'id="{existing["num"]}" ' + msg_attrs
        soap_body = f"""
        <SaveDraftRequest xmlns="urn:zimbraMail">
            <m {msg_attrs}>
                {recipients}
                <su>{subject_escaped}</su>
                {mime_xml}
                {attach_xml}
            </m>
        </SaveDraftRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        ns_mail = 'urn:zimbraMail'
        msg_elem = root.find(f'.//{{{ns_mail}}}m')

        new_id = msg_elem.get('id', '') if msg_elem is not None else ''
        _audit_write("saveDraft", account, {"draft_id": new_id, "replaced": existing["id"] if existing else None, "to": to, "cc": cc or None, "subject": subject,
                                            "reply_to_msg_id": reply_to_msg_id, "attachments": attached or None,
                                            "format": "html" if is_html else "text",
                                            "signature": signature["name"] if signature else None})

        draft_type = "reply draft" if reply_to_msg_id and not is_forward else \
                     "forward draft" if reply_to_msg_id and is_forward else \
                     "new draft"
        verb = "Updated" if existing else "Saved"
        if existing:
            draft_type = draft_type.replace("new draft", "draft")

        result = {
            "status": "success",
            "account": account,
            "draft_id": new_id,
            "updated": bool(existing),
            "format": "html" if is_html else "text",
            "signature": signature["name"] if signature else None,
            "attachments": attached or None,
            "draft_type": draft_type,
            "to": to,
            "cc": cc,
            "bcc": bcc,
            "subject": subject,
            "reply_to_msg_id": reply_to_msg_id,
            "display_message": f"{verb} {draft_type} ({'HTML' if is_html else 'plain text'}) in {account}'s Drafts folder (ID: {new_id})"
        }
        if existing:
            if kept_attachments:
                result["kept_attachments"] = kept_attachments
            if _folder_num(new_id) != existing["num"]:
                result["replaced_draft_id"] = existing["id"]
                result["update_note"] = "Zimbra gave the updated draft a new id; use draft_id above from now on."
        if include_signature and not signature:
            result["signature_note"] = "No default signature is set for this account (or it could not be read); saved without one."
        if reply_to_msg_id:
            result["note"] = ("Original message was auto-quoted in the draft body. No need to include it separately."
                              if quoted else "Could not read the original message; the draft has no quote.")

        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to save draft: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to save draft: {str(e)}"
        })


@_tool()
def deleteDraft(account: str, draft_ids: Union[str, List[str]], dry_run: bool = False) -> str:
    """Move one or more drafts to Trash (not a permanent delete; they can be restored from Trash).

    Only drafts in the Drafts folder are accepted. If any id is not such a draft, nothing is
    deleted. Sent, received and other messages are always refused.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        draft_ids: Draft id, comma-separated ids, or a list (from saveDraft or listDrafts). Example: "a1b2...:12345".
        dry_run: Only report what would be moved to Trash. Default: false.
    """
    logger.info(f"deleteDraft account={account} ids={draft_ids} dry_run={dry_run}")
    try:
        ids = draft_ids if isinstance(draft_ids, (list, tuple)) else str(draft_ids or "").split(",")
        ids = [str(i).strip() for i in ids if str(i).strip()]
        if not ids:
            return tool_response({"status": "error", "message": "draft_ids is required."})
        if len(ids) > 50:
            return tool_response({"status": "error", "message": "At most 50 drafts per call."})
        drafts = [_read_draft(account, i) for i in ids]
        refused = [r for r in (_not_a_draft_reason(d) for d in drafts) if r]
        if refused:
            return tool_response({"status": "error", "message": "Nothing was deleted. " + " ".join(refused)})
        nums = list(dict.fromkeys(d["num"] for d in drafts))
        listed = {d["num"]: {"id": d["id"], "subject": d["subject"], "to": d["to"]} for d in drafts}
        if dry_run:
            return tool_response({"status": "success", "dry_run": True, "account": account,
                                  "drafts": list(listed.values()), "count": len(listed),
                                  "display_message": f"Dry run: would move {len(listed)} draft(s) to Trash"}, "deleteDraft")
        root = query_zimbra_mail_api(f"""
        <MsgActionRequest xmlns="urn:zimbraMail">
            <action op="trash" id="{','.join(nums)}"/>
        </MsgActionRequest>""", account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        results, ok = [], 0
        for n in nums:
            after = _read_draft(account, n)
            trashed = not after.get("error") and after["folder_num"] == "3"
            ok += trashed
            results.append({**listed[n], "in_trash": trashed})
        _audit_write("deleteDraft", account, {"ids": [listed[n]["id"] for n in nums], "verified": ok})
        return tool_response({"status": "success" if ok == len(nums) else "partial", "account": account,
                              "drafts": results, "count": len(nums), "verified": ok,
                              "display_message": f"Moved {ok}/{len(nums)} draft(s) to Trash"}, "deleteDraft")
    except Exception as e:
        logger.error(f"Failed to delete draft: {e}")
        return tool_response({"status": "error", "message": f"Failed to delete draft: {str(e)}"})


@_tool()
def listDrafts(account: str, limit: int = 20) -> str:
    """List the drafts in an account's Drafts folder, newest first, with their ids.

    Args:
        account: Mailbox owner email. Example: "user@example.com".
        limit: Number of drafts (1-100). Default: 20.
    """
    logger.info(f"listDrafts account={account} limit={limit}")
    try:
        limit = max(1, min(int(limit or 20), 100))
        root = query_zimbra_mail_api(f"""
        <SearchRequest xmlns="urn:zimbraMail" types="message" sortBy="dateDesc" limit="{limit}" offset="0" recip="2">
            <query>in:drafts</query>
        </SearchRequest>""", account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")
        ns = '{urn:zimbraMail}'
        drafts = []
        resp = root.find(f'.//{ns}SearchResponse')
        resp = resp if resp is not None else root
        for m in resp.findall(f'{ns}m'):
            su = m.find(f'{ns}su')
            fr = m.find(f'{ns}fr')
            addrs = lambda t: [e.get('a', '') for e in m.findall(f'{ns}e') if e.get('t') == t]
            d_ms = int(m.get('d', '0') or 0)
            drafts.append({
                "id": m.get('id', ''),
                "subject": su.text if su is not None and su.text else "",
                "to": addrs('t'),
                "cc": addrs('c') or None,
                "date": datetime.fromtimestamp(d_ms / 1000).isoformat(timespec='seconds') if d_ms else None,
                "has_attachment": 'a' in (m.get('f') or ''),
                "fragment": (fr.text or "")[:150] if fr is not None else "",
            })
        more = resp.get('more') in ('1', 'true')
        return tool_response({"status": "success", "account": account, "drafts": drafts, "count": len(drafts),
                              "more": more,
                              "display_message": f"{len(drafts)} draft(s) in {account}'s Drafts"
                                                 + (" (more exist; raise limit)" if more else "")}, "listDrafts")
    except Exception as e:
        logger.error(f"Failed to list drafts: {e}")
        return tool_response({"status": "error", "message": f"Failed to list drafts: {str(e)}"})

# ------------------- Directory Search -------------------

def _searchGal_user_mode(query: str, search_type: str, limit: int) -> str:
    """SearchGalRequest via user mode (urn:zimbraAccount)"""
    type_map = {
        "accounts": "account",
        "groups": "group",
        "resources": "resource",
        "all": "all"
    }
    gal_type = type_map.get(search_type, "account")

    soap_body = f"""
    <SearchGalRequest xmlns="urn:zimbraAccount" type="{gal_type}" limit="{limit}">
        <name>{query}</name>
    </SearchGalRequest>
    """

    root = _query_user_soap(soap_body)
    parse_zimbra_response(root, namespace="urn:zimbraAccount")

    ns_acct = {'zimbra': 'urn:zimbraAccount'}
    results = []

    for cn_elem in root.findall('.//zimbra:cn', ns_acct):
        entry = {
            "type": None,
            "id": cn_elem.get('id'),
            "name": None,
            "display_name": None,
            "attributes": {}
        }
        for attr_elem in cn_elem.findall('.//zimbra:a', ns_acct):
            attr_name = attr_elem.get('n')
            attr_value = attr_elem.text
            if attr_name == 'email':
                entry["name"] = attr_value
            elif attr_name == 'fullName' or attr_name == 'displayName':
                entry["display_name"] = attr_value
            elif attr_name == 'type':
                entry["type"] = attr_value
            elif attr_name in ['zimbraAccountStatus', 'zimbraMailHost']:
                entry["attributes"][attr_name] = attr_value

        if not entry["type"]:
            entry["type"] = "account"
        results.append(entry)

    returned_count = len(results)
    has_more = returned_count == limit
    if has_more:
        display_msg = f"GAL search '{query}' showing first {returned_count} results (more may exist, narrow search)"
    else:
        display_msg = f"GAL search '{query}' found {returned_count} results (all displayed)"

    return tool_response({
        "status": "success",
        "results": results,
        "count": returned_count,
        "search_query": query,
        "limit": limit,
        "has_more": has_more,
        "auth_mode": "user",
        "display_message": display_msg
    })

@_tool()
def searchGal(query: str,
              domain: Optional[str] = None,
              search_type: str = "accounts",
              limit: int = 100) -> str:
    """Search Global Address List (GAL) — the company-wide directory — for accounts, groups, or resources by name or email. For personal address book, use searchContacts instead.

    Args:
        query: Search text. Matches cn, mail, displayName fields. Example: "john", "sales". Case-insensitive partial match.
        domain: Filter by domain. Example: "example.com". Default: all domains (user mode ignores this).
        search_type: Entry type. Values: "accounts", "groups", "resources", "all". Default: "accounts".
        limit: Max results. Default: 100. Range: 1-1000.
    """
    logger.info(f"Searching directory for '{query}' in domain={domain}, type={search_type}")

    if zimbra_config.auth_mode == "user":
        return _searchGal_user_mode(query, search_type, limit)

    # === ADMIN MODE: original code below ===
    try:
        # Map search_type to Zimbra types
        type_map = {
            "accounts": "accounts",
            "groups": "distributionlists",
            "resources": "resources",
            "all": "accounts,distributionlists,resources"
        }
        zimbra_types = type_map.get(search_type, "accounts")

        # Build domain element (not attribute!)
        domain_element = ""
        if domain:
            domain_element = f'<domain by="name">{domain}</domain>'

        # Build LDAP-style search query
        # Search in common name, mail, and display name fields
        search_query = f"(|(cn=*{query}*)(mail=*{query}*)(displayName=*{query}*))"

        soap_body = f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                types="{zimbra_types}"
                                limit="{limit}">
            {domain_element}
            <query>{search_query}</query>
        </SearchDirectoryRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}

        results = []

        # Parse accounts
        for account_elem in root.findall('.//zimbra:account', ns):
            entry = {
                "type": "account",
                "id": account_elem.get('id'),
                "name": account_elem.get('name'),
                "display_name": None,
                "attributes": {}
            }

            # Parse attributes
            for attr_elem in account_elem.findall('.//zimbra:a', ns):
                attr_name = attr_elem.get('n')
                attr_value = attr_elem.text

                if attr_name == 'displayName':
                    entry["display_name"] = attr_value
                elif attr_name in ['zimbraAccountStatus', 'zimbraMailHost']:
                    entry["attributes"][attr_name] = attr_value

            results.append(entry)

        # Parse distribution lists
        for dl_elem in root.findall('.//zimbra:dl', ns):
            entry = {
                "type": "distributionlist",
                "id": dl_elem.get('id'),
                "name": dl_elem.get('name'),
                "display_name": dl_elem.get('d'),
                "attributes": {}
            }
            results.append(entry)

        # Parse calendar resources
        for resource_elem in root.findall('.//zimbra:calresource', ns):
            entry = {
                "type": "resource",
                "id": resource_elem.get('id'),
                "name": resource_elem.get('name'),
                "display_name": None,
                "attributes": {}
            }

            for attr_elem in resource_elem.findall('.//zimbra:a', ns):
                attr_name = attr_elem.get('n')
                attr_value = attr_elem.text
                if attr_name == 'displayName':
                    entry["display_name"] = attr_value

            results.append(entry)

        # Create display message with pagination info
        returned_count = len(results)
        has_more = returned_count == limit

        if has_more:
            display_msg = f"GAL search '{query}' showing first {returned_count} results (more may exist, narrow search)"
        else:
            display_msg = f"GAL search '{query}' found {returned_count} results (all displayed)"

        return tool_response({
            "status": "success",
            "results": results,
            "count": returned_count,
            "search_query": query,
            "limit": limit,
            "has_more": has_more,
            "display_message": display_msg
        })

    except Exception as e:
        logger.error(f"Failed to search GAL: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search GAL: {str(e)}"
        })

@_tool()
def searchContacts(account: str,
                   query: str = "",
                   folder: str = "Contacts",
                   limit: int = 100,
                   offset: int = 0) -> str:
    """Search a user's personal address book / contacts by name, email, or phone number. For company-wide directory, use searchGal instead.

    Args:
        account: Account email to search contacts in. Example: "user@example.com".
        query: Search text. Matches name, email, phone, company fields. Example: "john", "0912". Default: "" (all contacts).
        folder: Contact folder name. Example: "Contacts", "Emailed Contacts". Default: "Contacts".
        limit: Max results. Default: 100. Range: 1-1000.
        offset: Starting position for pagination. Default: 0.
    """
    logger.info(f"Searching contacts: account={account}, query='{query}', folder={folder}")

    try:
        # Build search query
        search_query = f'in:"{folder}"'
        if query:
            search_query += f" {query}"

        soap_body = f"""
        <SearchRequest xmlns="urn:zimbraMail"
                       types="contact"
                       limit="{limit}"
                       offset="{offset}"
                       sortBy="nameAsc">
            <query>{search_query}</query>
        </SearchRequest>
        """

        root = query_zimbra_mail_api(soap_body, account)
        parse_zimbra_response(root, namespace="urn:zimbraMail")

        ns_mail = 'urn:zimbraMail'
        contacts = []

        for cn_elem in root.iter(f'{{{ns_mail}}}cn'):
            contact = {
                "id": cn_elem.get('id', ''),
                "file_as": cn_elem.get('fileAsStr', ''),
                "attributes": {}
            }

            # Parse contact attributes
            for attr_elem in cn_elem.iter(f'{{{ns_mail}}}a'):
                attr_name = attr_elem.get('n', '')
                attr_value = attr_elem.text or ''
                if attr_name:
                    contact["attributes"][attr_name] = attr_value

            # Extract common fields for convenience
            attrs = contact["attributes"]
            contact["display_name"] = attrs.get('fullName', attrs.get('firstName', '') + ' ' + attrs.get('lastName', '')).strip()
            contact["email"] = attrs.get('email', '')
            contact["company"] = attrs.get('company', '')
            contact["phone"] = attrs.get('workPhone', attrs.get('mobilePhone', attrs.get('homePhone', '')))
            contact["job_title"] = attrs.get('jobTitle', '')

            contacts.append(contact)

        # Pagination info
        search_resp = root.find(f'.//{{{ns_mail}}}SearchResponse')
        total = int(search_resp.get('total', len(contacts))) if search_resp is not None else len(contacts)
        has_more = search_resp.get('more', 'false') == '1' if search_resp is not None else False

        display_msg = (f"Found {len(contacts)} contacts in {account}'s '{folder}' "
                      f"(total: {total}, showing offset {offset})")
        if has_more:
            display_msg += f" — more results available, use offset={offset + limit}"

        return tool_response({
            "status": "success",
            "account": account,
            "contacts": contacts,
            "count": len(contacts),
            "total": total,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "display_message": display_msg
        })

    except Exception as e:
        logger.error(f"Failed to search contacts: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to search contacts: {str(e)}"
        })

# ------------------- COS Statistics -------------------

@admin_only_tool()
def countAccountByCOS(cos_name: Optional[str] = None) -> str:
    """Count accounts per COS (Class of Service) for license auditing and capacity planning.

    Args:
        cos_name: COS name to filter. Example: "default", "premium". Case-sensitive. Default: all COS.
    """
    logger.info(f"Counting accounts by COS{f': {cos_name}' if cos_name else ''}")

    try:
        # Step 1: Get all COS definitions
        soap_body = """
        <GetAllCosRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        cos_elems = root.findall('.//zimbra:cos', ns)

        cos_map = {}
        for cos_elem in cos_elems:
            cos_map[cos_elem.get('id')] = cos_elem.get('name')

        # Step 2: Count accounts per COS using paginated element counting
        cos_statistics = []
        total_accounts = 0
        ns = {'zimbra': 'urn:zimbraAdmin'}
        page_size = 1000

        for cos_id, cos_name_val in cos_map.items():
            if cos_name and cos_name_val != cos_name:
                continue

            count = 0
            offset = 0

            while True:
                count_soap = f"""
                <SearchDirectoryRequest xmlns="urn:zimbraAdmin"
                                        limit="{page_size}"
                                        offset="{offset}"
                                        types="accounts">
                    <query><![CDATA[(zimbraCOSId={cos_id})]]></query>
                </SearchDirectoryRequest>
                """

                count_root = query_zimbra_api(count_soap, enable_cache=False)
                parse_zimbra_response(count_root)

                search_resp = count_root.find('.//{urn:zimbraAdmin}SearchDirectoryResponse')

                # Try searchTotal first (if Zimbra returns it)
                if search_resp is not None and search_resp.get('searchTotal'):
                    count = int(search_resp.get('searchTotal'))
                    break

                # Otherwise count returned elements and paginate
                returned = len(count_root.findall('.//zimbra:account', ns))
                count += returned

                has_more = search_resp is not None and search_resp.get('more') == '1'
                if not has_more or returned == 0:
                    break
                offset += returned

            cos_statistics.append({
                "cos_id": cos_id,
                "cos_name": cos_name_val,
                "account_count": count
            })
            total_accounts += count

        cos_statistics.sort(key=lambda x: x['account_count'], reverse=True)

        return tool_response({
            "status": "success",
            "cos_statistics": cos_statistics,
            "total_accounts": total_accounts,
            "display_message": f"{len(cos_statistics)} COS total, {total_accounts} accounts total"
        })

    except Exception as e:
        logger.error(f"Failed to count accounts by COS: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to count accounts by COS: {str(e)}"
        })

# ------------------- DL Nested Relations -------------------

@admin_only_tool()
def getDLMembership(email: str) -> str:
    """Get all distribution lists that an account or DL belongs to, including nested membership.

    Args:
        email: Account or DL email address. Example: "user@example.com" or "group@example.com".
    """
    logger.info(f"Getting DL membership for {email}")

    try:
        soap_body = f"""
        <GetAccountMembershipRequest xmlns="urn:zimbraAdmin">
            <account by="name">{email}</account>
        </GetAccountMembershipRequest>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        dl_elems = root.findall('.//zimbra:dl', ns)

        member_of = []
        for dl_elem in dl_elems:
            dl_info = {
                "id": dl_elem.get('id'),
                "name": dl_elem.get('name'),
                "display_name": dl_elem.get('d'),
                "via": dl_elem.get('via')  # If member via another DL
            }
            member_of.append(dl_info)

        return tool_response({
            "status": "success",
            "email": email,
            "member_of": member_of,
            "count": len(member_of),
            "display_message": f"{email} belongs to {len(member_of)} distribution lists"
        })

    except Exception as e:
        logger.error(f"Failed to get DL membership: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get DL membership: {str(e)}"
        })

# ------------------- System Information -------------------

@_tool()
def getVersionInfo() -> str:
    """Get Zimbra server version, build, and release information."""
    logger.info("Getting Zimbra version information")

    if zimbra_config.auth_mode == "user":
        # User mode: use GetInfoRequest to get version
        try:
            soap_body = '<GetInfoRequest xmlns="urn:zimbraAccount" sections="mbox"/>'
            root = _query_user_soap(soap_body)
            parse_zimbra_response(root, namespace="urn:zimbraAccount")

            ns = {'zimbra': 'urn:zimbraAccount'}
            info_elem = root.find('.//zimbra:GetInfoResponse', ns)

            version_info = {}
            if info_elem is not None:
                version_info["version"] = info_elem.get('version')

            return tool_response({
                "status": "success",
                "auth_mode": "user",
                "version_info": version_info,
                "display_message": f"Zimbra {version_info.get('version', 'Unknown')} (user mode)"
            })

        except Exception as e:
            logger.error(f"Failed to get version info (user mode): {e}")
            return tool_response({
                "status": "error",
                "message": f"Failed to get version info: {str(e)}"
            })

    # === ADMIN MODE: original code below ===
    try:
        soap_body = """
        <GetVersionInfoRequest xmlns="urn:zimbraAdmin"/>
        """

        root = query_zimbra_api(soap_body)
        parse_zimbra_response(root)

        ns = {'zimbra': 'urn:zimbraAdmin'}
        info_elem = root.find('.//zimbra:info', ns)

        version_info = {}
        if info_elem is not None:
            version_info = {
                "version": info_elem.get('version'),
                "release": info_elem.get('release'),
                "build_date": info_elem.get('buildDate'),
                "build_host": info_elem.get('host'),
                "platform": info_elem.get('platform'),
                "edition": info_elem.get('type'),
                "major_version": info_elem.get('majorversion'),
                "minor_version": info_elem.get('minorversion'),
                "micro_version": info_elem.get('microversion')
            }

        # drop build placeholders such as platform="@@BUILD_PLATFORM@@"
        version_info = {k: v for k, v in version_info.items() if v and not str(v).startswith('@@')}
        result = {
            "status": "success",
            "version_info": version_info,
            "note": "This is the mailbox service (mailboxd) build. Patches for proxy, MTA or LDAP can be "
                    "newer; installed_release / getPatchLevel show the installed patch level.",
            "display_message": f"Zimbra {version_info.get('version', 'Unknown')} ({version_info.get('release', 'Unknown')})"
        }
        try:
            h = _host_api("hostinfo", timeout=20)
            result["installed_release"] = h.get("zmcontrol_version")
            result["patch_packages"] = h.get("patch_packages")
            if h.get("zmcontrol_version"):
                result["display_message"] += f"; installed: {h.get('zmcontrol_version')}"
        except Exception as e:
            result["installed_release"] = None
            result["installed_release_error"] = str(e)[:200]
        return tool_response(result)

    except Exception as e:
        logger.error(f"Failed to get version info: {e}")
        return tool_response({
            "status": "error",
            "message": f"Failed to get version info: {str(e)}"
        })


# ======================= v1.16.0: security response and admin tools =======================
# Write tools here (removeMessages, endSessions, lockAccount, setPasswordMustChange,
# queueAction) are dry runs unless confirm=true, and every confirmed change is written to
# the audit log. Tools that need the mail host (searchLoginHistory, getPatchLevel and the
# host part of getServerStats) use jt_zmmsgtrace's /api/audit and /api/hostinfo.

_NS_ADMIN = 'urn:zimbraAdmin'
_A = '{urn:zimbraAdmin}'
_M = '{urn:zimbraMail}'

# Attributes whose values are never returned (keys, hashes, secrets)
_SECRET_ATTR_RE = re.compile(r'(password|passwd|key|secret|signature|credentials?|scratchcodes|keystore)$'
                             r'|privatekey|secret', re.I)


def admin_mail_tool():
    """Registers a tool only in admin mode with mail read enabled (it opens other mailboxes)."""
    def decorator(func):
        if zimbra_config.auth_mode == "admin" and zimbra_config.enable_mail_read:
            return _tool()(func)
        return func
    return decorator


def _admin(soap_body: str, timeout: Optional[int] = None, attempts: Optional[int] = None) -> ET.Element:
    """Uncached admin SOAP call; raises with Zimbra's reason on a fault."""
    root = query_zimbra_api(soap_body, enable_cache=False, timeout=timeout, attempts=attempts)
    parse_zimbra_response(root)
    return root


def _attrs_multi(elem) -> Dict[str, Any]:
    """<a n=..> children -> {name: value or [values]} (keeps multi-valued attributes)."""
    out: Dict[str, Any] = {}
    for a in elem.findall(f'{_A}a'):
        n = a.get('n')
        if not n:
            continue
        v = a.text or ''
        if n in out:
            out[n] = out[n] if isinstance(out[n], list) else [out[n]]
            out[n].append(v)
        else:
            out[n] = v
    return out


def _redact(attrs: Dict[str, Any]) -> Dict[str, Any]:
    return {k: ('<redacted>' if _SECRET_ATTR_RE.search(k) and v not in ('', None, 'TRUE', 'FALSE') else v)
            for k, v in attrs.items()}


def _as_list(v) -> list:
    if v is None or v == '':
        return []
    return v if isinstance(v, list) else [v]


def _get_account_raw(email: str, attrs: Optional[str] = None, apply_cos: bool = True):
    """(id, name, attrs dict) of an account. attrs: comma-separated names or None for all."""
    attrs_attr = f' attrs="{_xml_text(attrs)}"' if attrs else ''
    root = _admin(f"""
        <GetAccountRequest xmlns="urn:zimbraAdmin" applyCos="{1 if apply_cos else 0}"{attrs_attr}>
            <account by="name">{_xml_text(email)}</account>
        </GetAccountRequest>""")
    acct = root.find(f'.//{_A}account')
    if acct is None:
        raise Exception(f"Account not found: {email}")
    return acct.get('id'), acct.get('name'), _attrs_multi(acct)


def _is_mcp_admin(email: str) -> bool:
    """The account this server logs in with: locking or logging it out would cut the tool off."""
    me = (zimbra_config.admin_user or '').strip().lower()
    e = (email or '').strip().lower()
    if not me:
        return False
    return e == me or ('@' not in me and e.split('@')[0] == me)


def _ms_iso(ms) -> Optional[str]:
    try:
        return datetime.fromtimestamp(int(ms) / 1000).isoformat(timespec='seconds')
    except (TypeError, ValueError, OSError):
        return None


def _ldap_time_iso(v) -> Optional[str]:
    t = _parse_zimbra_time(v)
    return t.astimezone().isoformat(timespec='seconds') if t else None


def _all_servers(service: Optional[str] = None) -> List[Dict[str, str]]:
    """[{name, id}] of servers, optionally only those running `service` (mailbox, mta, proxy...)."""
    svc = f' service="{service}"' if service else ''
    root = query_zimbra_api(f'<GetAllServersRequest xmlns="urn:zimbraAdmin"{svc}/>')
    parse_zimbra_response(root)
    return [{"name": s.get('name'), "id": s.get('id')} for s in root.findall(f'.//{_A}server')]


def _resolve_server(server_name: Optional[str], service: Optional[str] = None) -> Dict[str, str]:
    servers = _all_servers(service)
    if server_name:
        for s in servers:
            if s["name"].lower() == server_name.lower():
                return s
        raise Exception(f"Server not found: {server_name}. Known: {', '.join(s['name'] for s in servers)}")
    if not servers:
        raise Exception("No servers found")
    admin_host = (urlparse(zimbra_config.admin_url or '').hostname or '').lower()
    for s in servers:
        if s["name"].lower() == admin_host:
            return s
    return servers[0]


def _account_session_counts(names: Optional[set] = None) -> Dict[str, Dict[str, int]]:
    """{account: {protocol: sessions}} from DumpSessionsRequest."""
    root = _admin('<DumpSessionsRequest xmlns="urn:zimbraAdmin" listSessions="1"/>')
    resp = root.find(f'.//{_A}DumpSessionsResponse')
    out: Dict[str, Dict[str, int]] = {}
    if resp is None:
        return out
    for typ in resp:
        proto = typ.tag.replace(_A, '')
        for s in typ.iter(f'{_A}s'):
            name = s.get('name') or ''
            if names is None or name.lower() in names:
                out.setdefault(name, {}).setdefault(proto, 0)
                out[name][proto] += 1
    return out


# ------------------- host agent (jt_zmmsgtrace) -------------------

def _host_api(path: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
    """GET jt_zmmsgtrace /api/<path>. Raises a readable error when the host agent is missing."""
    if not zimbra_config.jt_zmmsgtrace_base_url or not zimbra_config.jt_zmmsgtrace_api_key:
        raise Exception("Host agent not configured: set JT_ZMMSGTRACE_URL / JT_ZMMSGTRACE_PORT / "
                        "JT_ZMMSGTRACE_API_KEY (jt_zmmsgtrace 2.4.3 or later on the mail server)")
    url = f"{zimbra_config.jt_zmmsgtrace_base_url}/api/{path}"
    try:
        r = http_session.get(url, params={k: v for k, v in (params or {}).items() if v not in (None, '')},
                             headers={"Authorization": f"Bearer {zimbra_config.jt_zmmsgtrace_api_key}",
                                      "Accept": "application/json"},
                             timeout=timeout or max(zimbra_config.request_timeout, 60))
    except requests.exceptions.RequestException as e:
        raise Exception(f"Host agent unreachable ({url}): {e}")
    if r.status_code == 404:
        raise Exception("Host agent too old: /api/" + path + " needs jt_zmmsgtrace 2.4.3 or later")
    try:
        data = r.json()
    except ValueError:
        if r.status_code == 200:
            raise Exception(f"Host agent too old: /api/{path} needs jt_zmmsgtrace 2.4.3 or later")
        raise Exception(f"Host agent returned HTTP {r.status_code} without JSON")
    if r.status_code != 200 or not data.get('success'):
        raise Exception(f"Host agent error (HTTP {r.status_code}): {data.get('message') or data.get('error')}")
    return data.get('data') or {}


# ======================= A. fixes: sessions =======================

@admin_only_tool()
def getActiveSessions(list_sessions: bool = False, group_by_account: bool = False) -> str:
    """Get currently active sessions (SOAP/web/ActiveSync, IMAP, POP3, admin) for monitoring.

    Args:
        list_sessions: Return each session (account, protocol, created, last access). Default: false (counts only).
        group_by_account: Group sessions by account with per-protocol counts. Default: false.
    """
    try:
        root = _admin('<DumpSessionsRequest xmlns="urn:zimbraAdmin" listSessions="1"/>')
        resp = root.find(f'.//{_A}DumpSessionsResponse')
        summary = {"total_sessions": int(resp.get('activeSessions', 0)) if resp is not None else 0}
        sessions = []
        if resp is not None:
            for typ in resp:
                proto = typ.tag.replace(_A, '')
                summary[f"{proto}_sessions"] = int(typ.get('activeSessions', 0))
                summary[f"{proto}_accounts"] = int(typ.get('activeAccounts', 0))
                for s in typ.iter(f'{_A}s'):
                    sessions.append({"account": s.get('name'), "protocol": proto, "session_id": s.get('sid'),
                                     "created": _ms_iso(s.get('cd')), "last_access": _ms_iso(s.get('ld'))})
        result = {"status": "success", "summary": summary,
                  "note": "soap = web client, mobile (ActiveSync) and API sessions; admin = admin console/API."}
        if group_by_account:
            grouped: Dict[str, Dict[str, Any]] = {}
            for s in sessions:
                g = grouped.setdefault(s["account"], {"account": s["account"], "sessions": 0, "by_protocol": {},
                                                      "last_access": None})
                g["sessions"] += 1
                g["by_protocol"][s["protocol"]] = g["by_protocol"].get(s["protocol"], 0) + 1
                if s["last_access"] and (not g["last_access"] or s["last_access"] > g["last_access"]):
                    g["last_access"] = s["last_access"]
            result["accounts"] = sorted(grouped.values(), key=lambda g: -g["sessions"])
        if list_sessions:
            result["sessions"] = sorted(sessions, key=lambda s: s["last_access"] or '', reverse=True)
        result["display_message"] = (f"{summary['total_sessions']} active sessions: " +
                                     ", ".join(f"{k.replace('_sessions', '')} {v}" for k, v in summary.items()
                                               if k.endswith('_sessions') and k != 'total_sessions'))
        return tool_response(result)
    except Exception as e:
        logger.error(f"Failed to get active sessions: {e}")
        return tool_response({"status": "error", "message": f"Failed to get active sessions: {e}"})


# ======================= B1. cross-mailbox search / removal =======================

_SYSTEM_ACCOUNT_FILTER = "(!(zimbraIsSystemResource=TRUE))(!(zimbraIsSystemAccount=TRUE))"


def _mailbox_accounts(domain: Optional[str], accounts: Optional[Union[str, List[str]]], max_accounts: int) -> List[str]:
    if accounts:
        lst = [a.strip() for a in (accounts.split(',') if isinstance(accounts, str) else accounts) if a and a.strip()]
        return lst[:max_accounts]
    dom = f'<domain by="name">{_xml_text(domain)}</domain>' if domain else ''
    root = _admin(f"""
        <SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="accounts" limit="{max_accounts}" attrs="zimbraAccountStatus">
            {dom}<query><![CDATA[(&{_SYSTEM_ACCOUNT_FILTER})]]></query>
        </SearchDirectoryRequest>""")
    names = [a.get('name') for a in root.findall(f'.//{_A}account')]
    return [n for n in names if n and not n.lower().startswith(('galsync', 'spam.', 'ham.', 'virus-quarantine'))]


def _build_mail_query(query: Optional[str], message_id: Optional[str], sender: Optional[str],
                      subject: Optional[str], include_trash_junk: bool) -> str:
    parts = []
    if query:
        parts.append(f"({query})")
    if message_id:
        mid = message_id.strip()
        if not mid.startswith('<'):
            mid = f"<{mid}>"
        parts.append(f'msgid:"{mid}"')
    if sender:
        parts.append(f'from:"{sender}"')
    if subject:
        parts.append(f'subject:"{subject}"')
    if not parts:
        raise Exception("Give at least one of query, message_id, sender, subject")
    if include_trash_junk:
        parts.append("is:anywhere")
    return " ".join(parts)


def _search_mailboxes(mail_query: str, accounts: List[str], per_account_limit: int):
    hits, errors = [], []
    for acct in accounts:
        try:
            root = query_zimbra_mail_api(f"""
                <SearchRequest xmlns="urn:zimbraMail" types="message" limit="{per_account_limit}" sortBy="dateDesc">
                    <query><![CDATA[{mail_query}]]></query>
                </SearchRequest>""", acct)
            parse_zimbra_response(root, namespace="urn:zimbraMail")
            for m in root.findall(f'.//{_M}m'):
                frm = [e.get('a') for e in m.findall(f'{_M}e') if e.get('t') == 'f']
                su = m.find(f'{_M}su')
                hits.append({"account": acct, "id": m.get('id'), "folder_id": m.get('l'),
                             "subject": su.text if su is not None else '', "from": frm[0] if frm else None,
                             "date": _ms_iso(m.get('d')), "size_bytes": int(m.get('s') or 0)})
        except Exception as e:
            errors.append({"account": acct, "error": str(e)[:200]})
    return hits, errors


@admin_mail_tool()
def searchAllMailboxes(query: Optional[str] = None,
                       message_id: Optional[str] = None,
                       sender: Optional[str] = None,
                       subject: Optional[str] = None,
                       domain: Optional[str] = None,
                       accounts: Optional[Union[str, List[str]]] = None,
                       include_trash_junk: bool = True,
                       max_accounts: int = 500,
                       per_account_limit: int = 50) -> str:
    """Find the same message (e.g. a phishing mail or malicious invitation) in every mailbox. Read only.

    Args:
        query: Zimbra search syntax, ANDed with the other filters. Example: 'from:bad@example.net has:attachment after:2026/12/01'.
        message_id: Message-ID header, with or without <>. Most precise way to find one message everywhere.
        sender: Sender address or domain. Example: "bad@example.net".
        subject: Subject phrase. Example: "Invoice overdue".
        domain: Only accounts of this domain. Default: all domains.
        accounts: Only these accounts (comma-separated or list). Default: all non-system accounts.
        include_trash_junk: Also search Trash and Junk. Default: true.
        max_accounts: Max mailboxes to search. Default: 500.
        per_account_limit: Max hits per mailbox. Default: 50.
    """
    try:
        mq = _build_mail_query(query, message_id, sender, subject, include_trash_junk)
        accts = _mailbox_accounts(domain, accounts, max(1, min(max_accounts, 5000)))
        hits, errors = _search_mailboxes(mq, accts, max(1, min(per_account_limit, 500)))
        per_acct: Dict[str, int] = {}
        for h in hits:
            per_acct[h["account"]] = per_acct.get(h["account"], 0) + 1
        return tool_response({
            "status": "success", "zimbra_query": mq, "mailboxes_searched": len(accts),
            "mailboxes_with_hits": len(per_acct), "total_hits": len(hits), "hits_per_account": per_acct,
            "hits": hits[:500], "truncated": len(hits) > 500, "errors": errors or None,
            "display_message": f"{len(hits)} message(s) in {len(per_acct)} of {len(accts)} mailboxes"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"searchAllMailboxes failed: {e}"})


@admin_mail_tool()
def removeMessages(query: Optional[str] = None,
                   message_id: Optional[str] = None,
                   sender: Optional[str] = None,
                   subject: Optional[str] = None,
                   domain: Optional[str] = None,
                   accounts: Optional[Union[str, List[str]]] = None,
                   action: str = "trash",
                   expected_count: Optional[int] = None,
                   confirm: bool = False,
                   max_messages: int = 500) -> str:
    """Remove the same message from every mailbox (incident response). Dry run unless confirm=true.

    Run once without confirm to see what matches, check the list, then call again with
    confirm=true and expected_count set to the dry-run total (aborts if the matches changed).

    Args:
        query: Zimbra search syntax, ANDed with the other filters. Example: 'from:bad@example.net after:2026/12/01'.
        message_id: Message-ID header, with or without <>. Preferred: matches exactly one message.
        sender: Sender address or domain.
        subject: Subject phrase.
        domain: Only accounts of this domain. Default: all domains.
        accounts: Only these accounts (comma-separated or list).
        action: "trash" (move to Trash, recoverable, default) or "delete" (permanent, cannot be undone).
        expected_count: Number of matches from the dry run; with confirm, abort if it differs.
        confirm: true = really move/delete. Default: false (dry run).
        max_messages: Refuse to act on more than this many messages. Default: 500.
    """
    try:
        if action not in ("trash", "delete"):
            return tool_response({"status": "error", "message": "action must be 'trash' or 'delete'"})
        # Trash/Junk are searched too (is:anywhere); for "trash", messages already in Trash are skipped
        mq = _build_mail_query(query, message_id, sender, subject, include_trash_junk=True)
        accts = _mailbox_accounts(domain, accounts, 5000)
        hits, errors = _search_mailboxes(mq, accts, 500)
        if action == "trash":
            hits = [h for h in hits if _folder_num(h["folder_id"] or '') != "3"]
        if len(hits) > max_messages:
            return tool_response({"status": "error", "total_hits": len(hits),
                                  "message": f"{len(hits)} matches exceed max_messages={max_messages}; narrow the filter"})
        summary = {"zimbra_query": mq, "action": action, "mailboxes_searched": len(accts),
                   "total_hits": len(hits), "hits": hits, "errors": errors or None}
        if not confirm:
            return tool_response({"status": "success", "dry_run": True, **summary,
                                  "next_step": f"Check the hits, then call again with confirm=true and expected_count={len(hits)}",
                                  "display_message": f"Dry run: {len(hits)} message(s) would be "
                                                     f"{'moved to Trash' if action == 'trash' else 'PERMANENTLY deleted'}"})
        if expected_count is not None and expected_count != len(hits):
            return tool_response({"status": "error", **summary,
                                  "message": f"Matches changed: expected {expected_count}, found {len(hits)}. Nothing was done; run the dry run again."})
        if errors:
            return tool_response({"status": "error", **summary,
                                  "message": "Some mailboxes could not be searched; nothing was done."})
        by_acct: Dict[str, List[str]] = {}
        for h in hits:
            by_acct.setdefault(h["account"], []).append(h["id"])
        done, failed = 0, []
        for acct, ids in by_acct.items():
            try:
                root = query_zimbra_mail_api(f"""
                    <MsgActionRequest xmlns="urn:zimbraMail">
                        <action op="{action}" id="{','.join(ids)}"/>
                    </MsgActionRequest>""", acct)
                parse_zimbra_response(root, namespace="urn:zimbraMail")
                done += len(ids)
            except Exception as e:
                failed.append({"account": acct, "ids": ids, "error": str(e)[:200]})
        # verify: search again
        after, _ = _search_mailboxes(mq, list(by_acct.keys()), 500)
        if action == "trash":
            after = [h for h in after if _folder_num(h["folder_id"] or '') != "3"]
        _audit_write("removeMessages", ",".join(by_acct.keys())[:500],
                     {"query": mq, "op": action, "requested": len(hits), "done": done,
                      "remaining": len(after), "failed": failed or None,
                      "messages": [{"account": h["account"], "id": h["id"], "subject": h["subject"][:120]} for h in hits]})
        return tool_response({"status": "success" if not failed and not after else "partial",
                              "action": action, "zimbra_query": mq, "processed": done,
                              "still_matching": len(after), "failed": failed or None,
                              "display_message": f"{done} message(s) {'moved to Trash' if action == 'trash' else 'permanently deleted'}"
                                                 f" in {len(by_acct)} mailbox(es); {len(after)} still match"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"removeMessages failed: {e}"})


# ======================= B2/B3. sessions, lock, password =======================

@admin_only_tool()
def endSessions(email: str, confirm: bool = False) -> str:
    """Log an account out everywhere: invalidates all its auth tokens (web, mobile, API). Dry run unless confirm=true.

    Use when an account may be compromised. Change the password too: IMAP/POP connections that
    are already open, and app-specific passwords, are not affected by token invalidation.

    Args:
        email: Account email address. Example: "user@example.com".
        confirm: true = invalidate the tokens. Default: false (dry run, shows current sessions).
    """
    try:
        if _is_mcp_admin(email):
            return tool_response({"status": "error", "message": "Refusing: this is the account the MCP server logs in with."})
        acct_id, name, attrs = _get_account_raw(email, "zimbraAuthTokenValidityValue,zimbraAccountStatus")
        current = int(attrs.get("zimbraAuthTokenValidityValue") or 0)
        sessions = _account_session_counts({name.lower()}).get(name, {})
        if not confirm:
            return tool_response({"status": "success", "dry_run": True, "account": name,
                                  "active_sessions": sessions, "zimbraAuthTokenValidityValue": current,
                                  "would_set": current + 1,
                                  "display_message": f"Dry run: would invalidate all auth tokens of {name} "
                                                     f"(sessions now: {sessions or 'none'}). Call again with confirm=true."})
        _admin(f"""<ModifyAccountRequest xmlns="urn:zimbraAdmin"><id>{acct_id}</id>
                   <a n="zimbraAuthTokenValidityValue">{current + 1}</a></ModifyAccountRequest>""")
        _, _, after = _get_account_raw(email, "zimbraAuthTokenValidityValue")
        ok = int(after.get("zimbraAuthTokenValidityValue") or 0) == current + 1
        _audit_write("endSessions", name, {"validity_from": current, "validity_to": current + 1, "verified": ok})
        return tool_response({"status": "success" if ok else "error", "account": name, "verified": ok,
                              "sessions_before": sessions,
                              "note": "Existing tokens are now rejected. Open IMAP/POP connections end when the client reconnects; "
                                      "change the password (and revoke app-specific passwords) if the account is compromised.",
                              "display_message": f"All auth tokens of {name} invalidated" if ok else "Change not confirmed on read-back"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"endSessions failed: {e}"})


@admin_only_tool()
def lockAccount(email: str, end_sessions: bool = True, confirm: bool = False) -> str:
    """Lock an account (zimbraAccountStatus=locked): it can no longer log in or receive logins. Dry run unless confirm=true.

    Mail is still delivered to a locked account. Undo with unlockAccount.

    Args:
        email: Account email address. Example: "user@example.com".
        end_sessions: Also invalidate its auth tokens so open web/mobile sessions end now. Default: true.
        confirm: true = lock it. Default: false (dry run).
    """
    try:
        if _is_mcp_admin(email):
            return tool_response({"status": "error", "message": "Refusing: this is the account the MCP server logs in with."})
        acct_id, name, attrs = _get_account_raw(
            email, "zimbraAccountStatus,zimbraAuthTokenValidityValue,zimbraIsAdminAccount,zimbraIsDelegatedAdminAccount")
        status = attrs.get("zimbraAccountStatus")
        is_admin = "TRUE" in (attrs.get("zimbraIsAdminAccount"), attrs.get("zimbraIsDelegatedAdminAccount"))
        if status == "locked":
            return tool_response({"status": "skipped", "account": name, "current_status": status,
                                  "message": "Account is already locked"})
        if not confirm:
            return tool_response({"status": "success", "dry_run": True, "account": name, "current_status": status,
                                  "is_admin": is_admin, "would_set": "locked", "would_end_sessions": end_sessions,
                                  "display_message": f"Dry run: would lock {name} (now {status})"
                                                     + (" - this is an ADMIN account" if is_admin else "")
                                                     + ". Call again with confirm=true."})
        mods = '<a n="zimbraAccountStatus">locked</a>'
        if end_sessions:
            mods += f'<a n="zimbraAuthTokenValidityValue">{int(attrs.get("zimbraAuthTokenValidityValue") or 0) + 1}</a>'
        _admin(f'<ModifyAccountRequest xmlns="urn:zimbraAdmin"><id>{acct_id}</id>{mods}</ModifyAccountRequest>')
        _, _, after = _get_account_raw(email, "zimbraAccountStatus")
        ok = after.get("zimbraAccountStatus") == "locked"
        _audit_write("lockAccount", name, {"from": status, "end_sessions": end_sessions, "verified": ok})
        return tool_response({"status": "success" if ok else "error", "account": name, "previous_status": status,
                              "current_status": after.get("zimbraAccountStatus"), "sessions_ended": end_sessions,
                              "display_message": f"{name} locked" if ok else "Lock not confirmed on read-back"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"lockAccount failed: {e}"})


@admin_only_tool()
def setPasswordMustChange(email: str, must_change: bool = True, confirm: bool = False) -> str:
    """Force (or stop forcing) a password change at the account's next login. Dry run unless confirm=true.

    Has no effect when the domain authenticates against external LDAP/AD: the password is changed there.

    Args:
        email: Account email address. Example: "user@example.com".
        must_change: true = must change at next login; false = clear the flag. Default: true.
        confirm: true = apply. Default: false (dry run).
    """
    try:
        acct_id, name, attrs = _get_account_raw(email, "zimbraPasswordMustChange")
        current = (attrs.get("zimbraPasswordMustChange") or "FALSE").upper() == "TRUE"
        warning = None
        try:
            droot = _admin(f'<GetDomainRequest xmlns="urn:zimbraAdmin" attrs="zimbraAuthMech">'
                           f'<domain by="name">{_xml_text(name.split("@")[1])}</domain></GetDomainRequest>')
            d = droot.find(f'.//{_A}domain')
            mech = (_attrs_multi(d).get("zimbraAuthMech") if d is not None else '') or 'zimbra'
            if mech.lower() != 'zimbra':
                warning = (f"Authentication is '{mech}' (external): the password lives in the external directory, "
                           "so this flag does not make the user change it there.")
        except Exception:
            pass
        if current == must_change:
            return tool_response({"status": "skipped", "account": name, "must_change": current,
                                  "message": "Already set", "warning": warning})
        if not confirm:
            return tool_response({"status": "success", "dry_run": True, "account": name, "current": current,
                                  "would_set": must_change, "warning": warning,
                                  "display_message": f"Dry run: zimbraPasswordMustChange {current} -> {must_change}. Call again with confirm=true."})
        _admin(f'<ModifyAccountRequest xmlns="urn:zimbraAdmin"><id>{acct_id}</id>'
               f'<a n="zimbraPasswordMustChange">{"TRUE" if must_change else "FALSE"}</a></ModifyAccountRequest>')
        _, _, after = _get_account_raw(email, "zimbraPasswordMustChange")
        ok = ((after.get("zimbraPasswordMustChange") or "FALSE").upper() == "TRUE") == must_change
        _audit_write("setPasswordMustChange", name, {"value": must_change, "verified": ok})
        return tool_response({"status": "success" if ok else "error", "account": name, "must_change": must_change,
                              "verified": ok, "warning": warning,
                              "display_message": f"{name}: password change at next login = {must_change}"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"setPasswordMustChange failed: {e}"})


# ======================= B4. login history =======================

@admin_only_tool()
def searchLoginHistory(account: Optional[str] = None,
                       ip: Optional[str] = None,
                       result: str = "all",
                       since_hours: int = 24,
                       limit: int = 100) -> str:
    """Login history from the mail server's audit log: successes, failures, lockouts, source IP, protocol, client.

    Needs the host agent (jt_zmmsgtrace 2.4.3+). Without it, only the directory's lockout data
    (recent failure times, lockout state, last login) is returned.

    Args:
        account: Account (substring). Example: "user@example.com". Default: all.
        ip: Client IP (substring). Example: "203.0.113.7". Default: all.
        result: "all", "failed" or "success". Default: "all".
        since_hours: Look back this many hours. Default: 24. Max: 744 (31 days, limited by log retention).
        limit: Max events returned (newest first); statistics cover all matches. Default: 100. Max: 2000.
    """
    out: Dict[str, Any] = {"status": "success"}
    try:
        data = _host_api("audit", {"account": account, "ip": ip, "result": result, "cmd": "Auth",
                                   "since_hours": since_hours, "limit": limit})
        out.update(source="audit.log", since_hours=data.get("since_hours"), stats=data.get("stats"),
                   returned=data.get("returned"), has_more=data.get("has_more"), events=data.get("events"),
                   log_files=data.get("files"))
        st = data.get("stats") or {}
        out["display_message"] = (f"{st.get('total', 0)} logins in {data.get('since_hours')}h: "
                                  f"{st.get('success', 0)} ok, {st.get('failed', 0)} failed, {st.get('lockout', 0)} lockout")
    except Exception as e:
        out["source"] = "directory only"
        out["host_agent_error"] = str(e)
    # Directory lockout data (always available)
    try:
        if account and '@' in account:
            _, name, a = _get_account_raw(account, "zimbraAccountStatus,zimbraPasswordLockoutFailureTime,"
                                                   "zimbraPasswordLockoutLockedTime,zimbraLastLogonTimestamp")
            out["directory"] = [{"account": name, "status": a.get("zimbraAccountStatus"),
                                 "recent_failures": [_ldap_time_iso(t) for t in _as_list(a.get("zimbraPasswordLockoutFailureTime"))],
                                 "locked_at": _ldap_time_iso(a.get("zimbraPasswordLockoutLockedTime")),
                                 "last_login": _ldap_time_iso(a.get("zimbraLastLogonTimestamp"))}]
        else:
            root = _admin("""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="accounts" limit="200"
                  attrs="zimbraAccountStatus,zimbraPasswordLockoutFailureTime,zimbraPasswordLockoutLockedTime,zimbraLastLogonTimestamp">
                  <query><![CDATA[(|(zimbraPasswordLockoutFailureTime=*)(zimbraAccountStatus=lockout))]]></query>
                  </SearchDirectoryRequest>""")
            rows = []
            for el in root.findall(f'.//{_A}account'):
                a = _attrs_multi(el)
                rows.append({"account": el.get('name'), "status": a.get("zimbraAccountStatus"),
                             "recent_failures": len(_as_list(a.get("zimbraPasswordLockoutFailureTime"))),
                             "last_failure": max((_ldap_time_iso(t) or '' for t in _as_list(a.get("zimbraPasswordLockoutFailureTime"))), default=None) or None,
                             "locked_at": _ldap_time_iso(a.get("zimbraPasswordLockoutLockedTime"))})
            out["directory_failures"] = sorted(rows, key=lambda r: r["last_failure"] or '', reverse=True)
            out["directory_note"] = ("Accounts with failed-password records kept by the lockout policy "
                                     "(cleared after a successful login or the failure window).")
    except Exception as e:
        out["directory_error"] = str(e)
    if "display_message" not in out:
        out["display_message"] = "Host agent unavailable; showing directory lockout data only"
    return tool_response(out)


# ======================= B5. privileged accounts =======================

_LOGIN_AS_RIGHTS = {"adminloginas", "adminlogincalendarresourceas", "loginas"}


def _grants(target_xml: str = '', grantee_xml: str = '') -> List[Dict[str, Any]]:
    root = _admin(f'<GetGrantsRequest xmlns="urn:zimbraAdmin">{target_xml}{grantee_xml}</GetGrantsRequest>')
    out = []
    for g in root.findall(f'.//{_A}grant'):
        t, ge, r = g.find(f'{_A}target'), g.find(f'{_A}grantee'), g.find(f'{_A}right')
        out.append({"target": {"type": t.get('type'), "name": t.get('name'), "id": t.get('id')} if t is not None else None,
                    "grantee": {"type": ge.get('type'), "name": ge.get('name'), "id": ge.get('id')} if ge is not None else None,
                    "right": (r.text or '').strip() if r is not None else None,
                    "deny": r is not None and r.get('deny') == '1',
                    "can_delegate": r is not None and r.get('canDelegate') == '1'})
    return out


@admin_only_tool()
def auditPrivilegedAccounts(domain: Optional[str] = None, inactive_days: int = 90) -> str:
    """Audit who has admin power: global/delegated/domain admins, admin groups and their members,
    and every grant that lets someone log in as other users (adminLoginAs / loginAs).

    Args:
        domain: Only check grants on this domain (admin accounts are always listed). Default: all domains.
        inactive_days: Flag admin accounts with no login for this many days. Default: 90.
    """
    try:
        warnings = []
        root = _admin("""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="accounts" limit="1000"
              attrs="zimbraIsAdminAccount,zimbraIsDelegatedAdminAccount,zimbraIsDomainAdminAccount,zimbraAccountStatus,zimbraLastLogonTimestamp,zimbraIsSystemAccount">
              <query><![CDATA[(|(zimbraIsAdminAccount=TRUE)(zimbraIsDelegatedAdminAccount=TRUE)(zimbraIsDomainAdminAccount=TRUE))]]></query>
              </SearchDirectoryRequest>""")
        cutoff = datetime.now(timezone.utc) - timedelta(days=inactive_days)
        admins = []
        for el in root.findall(f'.//{_A}account'):
            a = _attrs_multi(el)
            kind = ("global" if a.get("zimbraIsAdminAccount") == "TRUE" else
                    "domain" if a.get("zimbraIsDomainAdminAccount") == "TRUE" else "delegated")
            last = _parse_zimbra_time(a.get("zimbraLastLogonTimestamp"))
            row = {"account": el.get('name'), "type": kind, "status": a.get("zimbraAccountStatus"),
                   "last_login": last.astimezone().isoformat(timespec='seconds') if last else None,
                   "system_account": a.get("zimbraIsSystemAccount") == "TRUE"}
            admins.append(row)
            if row["status"] == "active" and not row["system_account"] and (last is None or last < cutoff):
                warnings.append(f"Admin {row['account']} ({kind}) is active but has no login in {inactive_days}+ days")
        groups = []
        groot = _admin("""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="distributionlists" limit="500"
              attrs="zimbraIsAdminGroup,zimbraMailStatus"><query><![CDATA[(zimbraIsAdminGroup=TRUE)]]></query>
              </SearchDirectoryRequest>""")
        for el in groot.findall(f'.//{_A}dl'):
            members = []
            try:
                mroot = _admin(f'<GetDistributionListRequest xmlns="urn:zimbraAdmin" limit="0">'
                               f'<dl by="id">{el.get("id")}</dl></GetDistributionListRequest>')
                members = [m.text for m in mroot.findall(f'.//{_A}dlm') if m.text]
            except Exception as e:
                members = [f"(could not read members: {str(e)[:80]})"]
            groups.append({"group": el.get('name'), "members": members})
        # grants: global + domains (+ entries carrying login-as ACEs)
        grants = []
        try:
            grants += _grants('<target type="global"/>')
        except Exception as e:
            warnings.append(f"global grants not readable: {e}")
        if domain:
            domains = [domain]
        else:
            droot = query_zimbra_api('<GetAllDomainsRequest xmlns="urn:zimbraAdmin"/>')
            parse_zimbra_response(droot)
            domains = [d.get('name') for d in droot.findall(f'.//{_A}domain')]
        for d in domains[:200]:
            try:
                grants += _grants(f'<target type="domain" by="name">{_xml_text(d)}</target>')
            except Exception as e:
                warnings.append(f"grants on {d} not readable: {str(e)[:100]}")
        # accounts/DLs that carry login-as ACEs themselves
        try:
            aroot = _admin("""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="accounts,distributionlists,resources"
                  limit="500" attrs="zimbraACE"><query><![CDATA[(zimbraACE=*)]]></query></SearchDirectoryRequest>""")
            for el2 in aroot.iter():
                if el2.tag in (f'{_A}account', f'{_A}dl', f'{_A}calresource'):
                    aces = _as_list(_attrs_multi(el2).get("zimbraACE"))
                    if any(re.search(r'loginAs', x, re.I) for x in aces):
                        ttype = el2.tag.replace(_A, '')
                        grants += _grants(f'<target type="{ttype}" by="id">{el2.get("id")}</target>')
        except Exception as e:
            warnings.append(f"per-account ACE scan failed: {str(e)[:100]}")
        login_as = [g for g in grants if (g["right"] or '').lower() in _LOGIN_AS_RIGHTS and not g["deny"]]
        for g in login_as:
            warnings.append(f"{g['grantee']['name'] if g['grantee'] else '?'} ({g['grantee']['type'] if g['grantee'] else '?'}) "
                            f"may log in as users of {g['target']['type']}:{g['target']['name']} via {g['right']}")
        admin_grants = [g for g in grants if g not in login_as]
        by_grantee: Dict[str, List[str]] = {}
        for g in admin_grants:
            key = f"{g['grantee']['name']} ({g['grantee']['type']})" if g['grantee'] else '?'
            by_grantee.setdefault(key, []).append(f"{'-' if g['deny'] else ''}{g['right']} on {g['target']['type']}:{g['target']['name']}")
        return tool_response({
            "status": "success",
            "admin_accounts": admins,
            "admin_groups": groups,
            "login_as_grants": login_as,
            "other_admin_grants_by_grantee": by_grantee,
            "warnings": warnings,
            "note": "Global admins can log in as anyone without a grant. login_as_grants lists the extra paths "
                    "(adminLoginAs / loginAs) given to delegated admins, groups or users.",
            "display_message": f"{len(admins)} admin accounts, {len(groups)} admin groups, "
                               f"{len(login_as)} login-as grants, {len(warnings)} warnings"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"auditPrivilegedAccounts failed: {e}"})


# ======================= B6. effective attribute value =======================

@admin_only_tool()
def getEffectiveAttr(email: str, attrs: str) -> str:
    """Show the value an account really uses for attributes, and where it comes from
    (account itself, its COS, the domain, or global config).

    Use this before judging who is affected by a setting: searchByAttribute only sees values
    stored on the account, not values inherited from the COS.

    Args:
        email: Account email address. Example: "user@example.com".
        attrs: Comma-separated attribute names. Example: "zimbraPrefCalendarAutoAddInvites,zimbraFeatureMobileSyncEnabled".
    """
    try:
        names = [a.strip() for a in attrs.split(',') if a.strip()]
        if not names:
            return tool_response({"status": "error", "message": "attrs is empty"})
        not_account = []
        while True:
            try:
                alist = ",".join(names)
                acct_id, name, own = _get_account_raw(email, alist + ",zimbraCOSId", apply_cos=False)
                break
            except Exception as e:
                m = re.search(r'requested attribute (\S+) is not on account', str(e))
                if not m or m.group(1) not in names:
                    raise
                names.remove(m.group(1))
                not_account.append(m.group(1))
                if not names:
                    return tool_response({"status": "error", "message": f"Not account attributes: {', '.join(not_account)}"})
        _, _, eff = _get_account_raw(email, alist, apply_cos=True)
        # COS: account's own, else the domain default COS, else "default"
        cos_id = own.get("zimbraCOSId")
        dom_name = name.split('@')[1]
        droot = _admin(f'<GetDomainRequest xmlns="urn:zimbraAdmin" applyConfig="0">'
                       f'<domain by="name">{_xml_text(dom_name)}</domain></GetDomainRequest>')
        dattrs = _attrs_multi(droot.find(f'.//{_A}domain'))
        cos_source = "account"
        if not cos_id:
            cos_id = dattrs.get("zimbraDomainDefaultCOSId")
            cos_source = "domain default COS"
        cos_xml = f'<cos by="id">{cos_id}</cos>' if cos_id else '<cos by="name">default</cos>'
        if not cos_id:
            cos_source = "global default COS"
        try:
            croot = _admin(f'<GetCosRequest xmlns="urn:zimbraAdmin" attrs="{_xml_text(alist)}">{cos_xml}</GetCosRequest>')
        except Exception:  # an account-only attribute in the list: read the whole COS instead
            croot = _admin(f'<GetCosRequest xmlns="urn:zimbraAdmin">{cos_xml}</GetCosRequest>')
        cos_el = croot.find(f'.//{_A}cos')
        cattrs = _attrs_multi(cos_el) if cos_el is not None else {}
        groot = query_zimbra_api('<GetAllConfigRequest xmlns="urn:zimbraAdmin"/>')
        parse_zimbra_response(groot)
        gattrs = _attrs_multi(groot.find(f'.//{_A}GetAllConfigResponse'))
        rows = []
        for n in names:
            levels = {"account": own.get(n), "cos": cattrs.get(n), "domain": dattrs.get(n), "global": gattrs.get(n)}
            effective = eff.get(n)
            source = next((lvl for lvl in ("account", "cos") if levels[lvl] not in (None, '')), None)
            if source is None and effective not in (None, ''):
                source = next((lvl for lvl in ("domain", "global") if levels[lvl] == effective), "inherited/default")
            row = {"attribute": n, "effective_value": effective, "source": source or "not set",
                   "levels": {k: v for k, v in levels.items() if v not in (None, '')}}
            if _SECRET_ATTR_RE.search(n):
                row = {**row, "effective_value": "<redacted>", "levels": {k: "<redacted>" for k in row["levels"]}}
            rows.append(row)
        return tool_response({"status": "success", "account": name,
                              "cos": {"name": cos_el.get('name') if cos_el is not None else None, "chosen_by": cos_source},
                              "attributes": rows,
                              "not_account_attributes": not_account or None,
                              "note": "effective_value is what Zimbra applies (account value, else COS). Domain and "
                                      "global values only apply to attributes Zimbra inherits from them.",
                              "display_message": "; ".join(f"{r['attribute']}={r['effective_value']} (from {r['source']})" for r in rows)})
    except Exception as e:
        return tool_response({"status": "error", "message": f"getEffectiveAttr failed: {e}"})


# ======================= B7. global / server config =======================

def _filter_attrs(attrs: Dict[str, Any], attr_filter: str, limit: int):
    try:
        rx = re.compile(attr_filter, re.I)
    except re.error as e:
        raise Exception(f"attr_filter is not a valid regex: {e}")
    hit = {k: v for k, v in sorted(attrs.items()) if rx.search(k)}
    keys = list(hit)[:limit]
    return _redact({k: hit[k] for k in keys}), len(hit)


@admin_only_tool()
def getGlobalConfig(attr_filter: str, limit: int = 100) -> str:
    """Read global configuration attributes matching a regex (secrets are redacted).

    Args:
        attr_filter: Regex on attribute names (required; the full config is very large). Example: "ReverseProxySSL|SmtpHostname|MtaLmtpHostLookup".
        limit: Max attributes returned. Default: 100.
    """
    try:
        root = query_zimbra_api('<GetAllConfigRequest xmlns="urn:zimbraAdmin"/>')
        parse_zimbra_response(root)
        attrs = _attrs_multi(root.find(f'.//{_A}GetAllConfigResponse'))
        sel, total = _filter_attrs(attrs, attr_filter, limit)
        return tool_response({"status": "success", "attr_filter": attr_filter, "matched": total,
                              "returned": len(sel), "attributes": sel,
                              "display_message": f"{total} global attribute(s) match '{attr_filter}'"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"getGlobalConfig failed: {e}"})


@admin_only_tool()
def getServerConfig(attr_filter: str, server_name: Optional[str] = None, include_inherited: bool = True,
                    limit: int = 100) -> str:
    """Read a server's configuration attributes matching a regex (secrets are redacted).

    Args:
        attr_filter: Regex on attribute names (required). Example: "zimbraServiceEnabled|ReverseProxy|MailPort".
        server_name: Server hostname. Default: the server the admin URL points to.
        include_inherited: true = values in effect (global config applied); false = only values set on the server. Default: true.
        limit: Max attributes returned. Default: 100.
    """
    try:
        srv = _resolve_server(server_name)
        root = _admin(f'<GetServerRequest xmlns="urn:zimbraAdmin" applyConfig="{1 if include_inherited else 0}">'
                      f'<server by="id">{srv["id"]}</server></GetServerRequest>')
        attrs = _attrs_multi(root.find(f'.//{_A}server'))
        sel, total = _filter_attrs(attrs, attr_filter, limit)
        return tool_response({"status": "success", "server": srv["name"], "include_inherited": include_inherited,
                              "attr_filter": attr_filter, "matched": total, "returned": len(sel), "attributes": sel,
                              "display_message": f"{total} attribute(s) of {srv['name']} match '{attr_filter}'"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"getServerConfig failed: {e}"})


# ======================= B8. patch level =======================

@admin_only_tool()
def getPatchLevel(include_all_packages: bool = False) -> str:
    """Installed Zimbra patch level: zmcontrol -v release, patch packages (zimbra-patch, proxy-patch,
    mta-patch, ldap-patch), key component versions (nginx, OpenJDK, Postfix, OpenSSL) and patch install history.

    getVersionInfo only shows the mailbox service build, which can be older than the installed patches.
    Needs the host agent (jt_zmmsgtrace 2.4.3+ on the mail server).

    Args:
        include_all_packages: Also list every installed zimbra-* package. Default: false.
    """
    try:
        d = _host_api("hostinfo", {"all_packages": "1" if include_all_packages else None})
        out = {"status": "success", "host": d.get("hostname"), "release": d.get("zmcontrol_version"),
               "patch_packages": d.get("patch_packages"), "key_packages": d.get("key_packages"),
               "patch_history": (d.get("patch_history") or [])[-15:], "os": d.get("os"), "kernel": d.get("kernel"),
               "package_count": d.get("package_count")}
        if include_all_packages:
            out["all_packages"] = d.get("all_packages")
        try:
            vroot = query_zimbra_api('<GetVersionInfoRequest xmlns="urn:zimbraAdmin"/>')
            info = vroot.find(f'.//{_A}info')
            out["mailboxd_version"] = info.get('version') if info is not None else None
        except Exception:
            pass
        last = (d.get("patch_history") or [{}])[-1]
        out["display_message"] = f"{d.get('zmcontrol_version')}; last patch: {last.get('entry')} ({last.get('time')})"
        return tool_response(out)
    except Exception as e:
        return tool_response({"status": "error", "message": f"getPatchLevel failed: {e}"})


# ======================= B9. certificates =======================

def _cert_time(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    s = re.sub(r'\s+', ' ', s.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


@admin_only_tool()
def getCertificateInfo(server_name: Optional[str] = None, warn_days: int = 30) -> str:
    """Deployed TLS certificates per service (proxy, mailboxd, MTA, LDAP): subject, SAN, issuer, expiry,
    days left, and whether all services use the same certificate.

    Args:
        server_name: Server hostname. Default: all servers.
        warn_days: Warn when a certificate expires within this many days. Default: 30.
    """
    try:
        servers = [_resolve_server(server_name)] if server_name else _all_servers()
        now = datetime.now(timezone.utc)
        certs, warnings, source = [], [], "GetCertRequest"
        agent_host = (urlparse(zimbra_config.jt_zmmsgtrace_base_url or '').hostname or '').lower()
        if len(servers) == 1 and agent_host:
            try:
                for c in _host_api("certs").get("certificates", []):
                    na = _cert_time(c.get("not_after"))
                    certs.append({"server": servers[0]["name"], "service": c.get("service"), "subject": c.get("subject"),
                                  "san": c.get("san") or [], "issuer": c.get("issuer"), "not_before": c.get("not_before"),
                                  "not_after": na.isoformat() if na else c.get("not_after"),
                                  "days_left": (na - now).days if na else None, "sha256": c.get("sha256")})
                source = "host agent (deployed certificate files)"
                for row in certs:
                    if row["days_left"] is not None and row["days_left"] < warn_days:
                        warnings.append(f"{row['server']} {row['service']}: expires in {row['days_left']} days ({row['not_after']})")
                servers = []
            except Exception as e:
                warnings.append(f"host agent: {str(e)[:120]}; falling back to GetCertRequest")
        for srv in servers:
            try:
                root = _admin(f'<GetCertRequest xmlns="urn:zimbraAdmin" type="all" server="{srv["id"]}"/>',
                              timeout=120, attempts=1)
            except Exception as e:
                warnings.append(f"{srv['name']}: {str(e)[:150]}")
                continue
            for c in root.findall(f'.//{_A}cert'):
                def t(tag):
                    el = c.find(f'{_A}{tag}')
                    return el.text.strip() if el is not None and el.text else None
                na = _cert_time(t('notAfter'))
                days = (na - now).days if na else None
                row = {"server": c.get('server') or srv['name'], "service": c.get('type'), "subject": t('subject'),
                       "san": [x.strip() for x in (t('SubjectAltName') or '').split(',') if x.strip()],
                       "issuer": t('issuer'), "not_before": t('notBefore'),
                       "not_after": na.isoformat() if na else t('notAfter'), "days_left": days}
                certs.append(row)
                if days is not None and days < warn_days:
                    warnings.append(f"{row['server']} {row['service']}: expires in {days} days ({row['not_after']})")
        same = {}
        for c in certs:
            same.setdefault(c["server"], set()).add(c.get("sha256") or (c["subject"], c["not_after"]))
        consistent = {s: len(v) == 1 for s, v in same.items()}
        for s, ok in consistent.items():
            if not ok:
                warnings.append(f"{s}: services use different certificates")
        soonest = min((c["days_left"] for c in certs if c["days_left"] is not None), default=None)
        return tool_response({"status": "success", "source": source, "certificates": certs,
                              "same_cert_on_all_services": consistent,
                              "warnings": warnings,
                              "display_message": f"{len(certs)} certificate(s); soonest expiry in {soonest} days"
                                                 + (f"; {len(warnings)} warning(s)" if warnings else "")})
    except Exception as e:
        return tool_response({"status": "error", "message": f"getCertificateInfo failed: {e}"})


# ======================= B10. mail queue actions =======================

@admin_only_tool()
def queueAction(server_name: str,
                action: str,
                queue_name: str = "deferred",
                ids: Optional[Union[str, List[str]]] = None,
                sender: Optional[str] = None,
                recipient: Optional[str] = None,
                confirm: bool = False,
                max_messages: int = 500) -> str:
    """Hold, release, requeue or delete queued messages (Postfix queue). Dry run unless confirm=true.

    Pick the messages by queue ids (from getQueueList) and/or a sender/recipient substring.
    "delete" removes the messages for good. "release" only applies to the hold queue.

    Args:
        server_name: MTA server hostname. Example: "mail.example.com".
        action: "hold", "release", "requeue" or "delete".
        queue_name: "deferred", "active", "incoming", "hold" or "corrupt". Default: "deferred".
        ids: Queue ids (comma-separated or list).
        sender: Only messages whose sender contains this text. Example: "bad@example.net".
        recipient: Only messages with a recipient containing this text.
        confirm: true = perform the action. Default: false (dry run).
        max_messages: Refuse to act on more than this many messages. Default: 500.
    """
    try:
        action = (action or '').lower()
        if action not in ("hold", "release", "requeue", "delete"):
            return tool_response({"status": "error", "message": "action must be hold, release, requeue or delete"})
        if action == "release" and queue_name != "hold":
            return tool_response({"status": "error", "message": "release only applies to queue_name='hold'"})
        id_list = [i.strip() for i in (ids.split(',') if isinstance(ids, str) else (ids or [])) if i and i.strip()]
        if not (id_list or sender or recipient):
            return tool_response({"status": "error", "message": "Give ids, sender or recipient (no 'whole queue' action)"})

        def scan():
            root = _admin(f'<GetMailQueueRequest xmlns="urn:zimbraAdmin"><server name="{_xml_text(server_name)}">'
                          f'<queue name="{_xml_text(queue_name)}" scan="1" wait="5"><query limit="5000" offset="0"/></queue>'
                          f'</server></GetMailQueueRequest>', timeout=60)
            items = []
            for qi in root.findall(f'.//{_A}qi'):
                rcpts = [r.get('addr') or '' for r in qi.findall(f'{_A}recipient')] or [qi.get('to') or '']
                items.append({"id": qi.get('id'), "sender": qi.get('from'), "recipients": rcpts,
                              "time": _ms_iso(qi.get('time')) or qi.get('time'), "size": qi.get('size')})
            return items

        def pick(items):
            sel = items
            if id_list:
                sel = [i for i in sel if i["id"] in id_list]
            if sender:
                sel = [i for i in sel if sender.lower() in (i["sender"] or '').lower()]
            if recipient:
                sel = [i for i in sel if any(recipient.lower() in r.lower() for r in i["recipients"])]
            return sel

        before = pick(scan())
        if len(before) > max_messages:
            return tool_response({"status": "error", "message": f"{len(before)} matches exceed max_messages={max_messages}"})
        if not before:
            return tool_response({"status": "success", "matched": 0, "message": f"No matching messages in {queue_name}"})
        if not confirm:
            return tool_response({"status": "success", "dry_run": True, "action": action, "queue": queue_name,
                                  "matched": len(before), "messages": before[:200],
                                  "display_message": f"Dry run: {action} {len(before)} message(s) in {queue_name}. Call again with confirm=true."})
        qids = ",".join(i["id"] for i in before)
        _admin(f'<MailQueueActionRequest xmlns="urn:zimbraAdmin"><server name="{_xml_text(server_name)}">'
               f'<queue name="{_xml_text(queue_name)}"><action op="{action}" by="id">{qids}</action></queue>'
               f'</server></MailQueueActionRequest>')
        time.sleep(2)
        left = {i["id"] for i in scan()} & {i["id"] for i in before}
        _audit_write("queueAction", server_name, {"op": action, "queue": queue_name, "ids": qids,
                                                  "count": len(before), "still_in_queue": len(left)})
        return tool_response({"status": "success", "action": action, "queue": queue_name, "requested": len(before),
                              "still_in_queue": len(left),
                              "note": "requeue keeps messages in the queue until the next delivery attempt",
                              "display_message": f"{action}: {len(before)} message(s); {len(left)} still in {queue_name}"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"queueAction failed: {e}"})


# ======================= B11. server statistics =======================

_KEY_STATS = ("heap_used", "heap_free", "mbox_cache", "mbox_cache_size", "mbox_count", "db_pool_size",
              "db_conn_ms_avg", "soap_sessions", "soap_count", "soap_ms_avg", "imap_conn", "imap_ssl_conn",
              "pop_conn", "pop_ssl_conn", "lmtp_rcvd_msgs", "lmtp_dlvd_msgs", "gc_minor_count", "gc_major_count",
              "lucene_ix_cmt_count", "account_cache_size", "msg_cache_size")


@admin_only_tool()
def getServerStats(stat_filter: Optional[str] = None, include_host: bool = True) -> str:
    """Mailbox server statistics (Java heap, connections, caches, SOAP latency) plus host load,
    memory and disk usage when the host agent is available.

    Args:
        stat_filter: Regex on stat names to return instead of the default key set. Example: "heap|gc_". Use ".*" for all.
        include_host: Add load, memory and disk from the host agent. Default: true.
    """
    try:
        root = _admin('<GetServerStatsRequest xmlns="urn:zimbraAdmin"/>')
        stats = {}
        for s in root.findall(f'.//{_A}stat'):
            v = s.text
            try:
                v = float(v) if '.' in (v or '') else int(v)
            except (TypeError, ValueError):
                pass
            stats[s.get('name')] = v
        if stat_filter:
            rx = re.compile(stat_filter, re.I)
            sel = {k: v for k, v in stats.items() if rx.search(k)}
        else:
            sel = {k: stats[k] for k in _KEY_STATS if k in stats}
        out = {"status": "success", "server_stats": sel, "available_stats": len(stats)}
        if include_host:
            try:
                h = _host_api("hostinfo")
                mem = h.get("memory") or {}
                out["host"] = {"hostname": h.get("hostname"), "loadavg": h.get("loadavg"), "cpu_count": h.get("cpu_count"),
                               "uptime_days": round((h.get("uptime_seconds") or 0) / 86400, 1),
                               "memory_total_gb": round(mem.get("MemTotal", 0) / 2**30, 1),
                               "memory_available_gb": round(mem.get("MemAvailable", 0) / 2**30, 1),
                               "swap_used_gb": round((mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)) / 2**30, 2),
                               "disks": [{"path": d["path"], "used_percent": d["used_percent"],
                                          "avail_gb": round(d["avail_bytes"] / 2**30, 1),
                                          "total_gb": round(d["total_bytes"] / 2**30, 1)} for d in h.get("disks") or []]}
            except Exception as e:
                out["host_agent_error"] = str(e)
        hp = out.get("host", {})
        out["display_message"] = (f"heap used {sel.get('heap_used', '?')}, " if 'heap_used' in sel else '') + \
            (f"load {hp.get('loadavg')}, disk {[(d['path'], d['used_percent']) for d in hp.get('disks', [])]}" if hp else "server stats")
        return tool_response(out)
    except Exception as e:
        return tool_response({"status": "error", "message": f"getServerStats failed: {e}"})


# ======================= B12-B14. Network Edition =======================

_LICENSE_HIDE = {"Signature", "SignatureFields", "KeystoreId", "ActivationComputerId"}


@admin_only_tool()
def getLicenseInfo() -> str:
    """Network Edition license: type, validity dates, days until expiry, account limits and usage. Not available on open source Zimbra."""
    try:
        root = _admin('<GetLicenseRequest xmlns="urn:zimbraAdmin"/>')
        sections: Dict[str, Dict[str, Any]] = {}
        limits = []
        lic_resp = root.find(f'.//{_A}GetLicenseResponse')
        for sec in (list(lic_resp) if lic_resp is not None else []):
            sname = sec.tag.replace(_A, '')
            for a in sec.findall(f'{_A}attr'):
                n = a.get('name')
                if n in _LICENSE_HIDE:
                    continue
                mx, us, fs = a.find(f'{_A}maxLimit'), a.find(f'{_A}usedLimit'), a.find(f'{_A}featureStatus')
                if mx is not None:
                    row = {"feature": n, "enabled": (fs.text if fs is not None else '') == 'true'}
                    if mx.text and mx.text.strip().lstrip('-').isdigit():
                        row["max"], row["used"] = int(mx.text), int(us.text) if us is not None and (us.text or '').lstrip('-').isdigit() else None
                    limits.append(row)
                else:
                    sections.setdefault(sname, {})[n] = (a.text or '').strip()
        info = {**sections.get('license', {}), **sections.get('activation', {}), **sections.get('info', {})}
        acct = next((l for l in limits if l["feature"] == "AccountsLimit"), {})
        days = info.get("DaysUntilLicenseExpiry")
        perpetual = (info.get("LicenseType") or '').lower() == 'perpetual' or not info.get("ValidUntil")
        warn = []
        if not perpetual and days and days.lstrip('-').isdigit() and int(days) < 30:
            warn.append(f"License expires in {days} days")
        if acct.get("max") and acct.get("used") is not None and acct["used"] >= acct["max"] * 0.9:
            warn.append(f"Accounts {acct['used']}/{acct['max']} (90%+ of the license)")
        on_hold = info.get("FeaturesOnHold")
        return tool_response({"status": "success",
                              "license": {k: info.get(k) for k in ("LicenseType", "InstallType", "Status", "ValidFrom", "ValidUntil",
                                                                   "DaysUntilLicenseExpiry", "GracePeriodInDays", "RemainingGracePeriodDays",
                                                                   "IssuedOn", "IssuedToName", "ResellerName", "LicenseVersion",
                                                                   "ZimbraVersion", "TotalAccounts", "TotalAdminAccounts", "ServerTime")
                                          if info.get(k) not in (None, '')},
                              "limits": [l for l in limits if "max" in l],
                              "features": {l["feature"]: l["enabled"] for l in limits if "max" not in l},
                              "features_on_hold": on_hold or None, "warnings": warn,
                              "expires": None if perpetual else info.get("ValidUntil"),
                              "display_message": (f"{info.get('LicenseType', '?')} license, "
                                                  + ("no expiry" if perpetual else f"valid until {info.get('ValidUntil')} ({days} days)")
                                                  + f"; accounts {acct.get('used')}/{acct.get('max')}")})
    except Exception as e:
        msg = str(e)
        if 'unknown document' in msg.lower() or 'UNKNOWN_DOCUMENT' in msg:
            msg = "Not a Network Edition server (no license API)"
        return tool_response({"status": "error", "message": f"getLicenseInfo failed: {msg}"})


@admin_only_tool()
def getBackupStatus(server_name: Optional[str] = None, limit: int = 10) -> str:
    """Network Edition backups: recent full/incremental backups with time and result, backup disk space,
    and the backup target. Not available on open source Zimbra.

    Args:
        server_name: Mailbox server hostname. Default: the server the admin URL points to.
        limit: Max backups listed (newest first). Default: 10.
    """
    try:
        srv = _resolve_server(server_name, "mailbox")
        root = _admin(f'<BackupQueryRequest xmlns="urn:zimbraAdmin"><query server="{_xml_text(srv["name"])}"/></BackupQueryRequest>')
        resp = root.find(f'.//{_A}BackupQueryResponse')
        backups = []
        for b in root.findall(f'.//{_A}backup'):
            backups.append({"label": b.get('label'), "type": b.get('type'), "aborted": b.get('aborted') == '1',
                            "start": _ms_iso(b.get('start')), "end": _ms_iso(b.get('end')),
                            "accounts": b.get('accountsCount') or b.get('numAccounts'),
                            "errors": len(b.findall(f'.//{_A}error'))})
        backups.sort(key=lambda x: x["start"] or '', reverse=True)
        target = None
        try:
            sroot = _admin(f'<GetServerRequest xmlns="urn:zimbraAdmin" applyConfig="1" attrs="zimbraBackupTarget,zimbraBackupMode">'
                           f'<server by="id">{srv["id"]}</server></GetServerRequest>')
            sa = _attrs_multi(sroot.find(f'.//{_A}server'))
            target = {"target": sa.get("zimbraBackupTarget"), "mode": sa.get("zimbraBackupMode")}
        except Exception:
            pass
        free, total = int(resp.get('freeSpace', 0) or 0), int(resp.get('totalSpace', 0) or 0)
        last_full = next((b for b in backups if b["type"] == "full"), None)
        warn = []
        if not backups:
            warn.append("No Zimbra backups found (backups may be done another way, e.g. VM snapshots)")
        elif last_full and last_full["start"] and datetime.fromisoformat(last_full["start"]) < datetime.now() - timedelta(days=8):
            warn.append(f"Last full backup is older than 8 days ({last_full['start']})")
        if any(b["aborted"] or b["errors"] for b in backups[:3]):
            warn.append("One of the last 3 backups was aborted or had errors")
        return tool_response({"status": "success", "server": srv["name"], "backup_target": target,
                              "disk": {"free_gb": round(free / 2**30, 1), "total_gb": round(total / 2**30, 1)},
                              "backups": backups[:limit], "backup_count": len(backups), "warnings": warn,
                              "display_message": (f"Last backup {backups[0]['type']} at {backups[0]['start']}" if backups
                                                  else "No Zimbra backups found")})
    except Exception as e:
        msg = str(e)
        if 'unknown document' in msg.lower():
            msg = "Not a Network Edition server (no backup API)"
        return tool_response({"status": "error", "message": f"getBackupStatus failed: {msg}"})


@admin_only_tool()
def getTwoFactorStatus(domain: Optional[str] = None) -> str:
    """Two-factor authentication: which accounts have it enabled, which COS make it available or required,
    and accounts with app-specific passwords (which bypass 2FA). Network Edition feature.

    Args:
        domain: Only accounts of this domain. Default: all domains.
    """
    try:
        dom = f'<domain by="name">{_xml_text(domain)}</domain>' if domain else ''
        croot = query_zimbra_api('<GetAllCosRequest xmlns="urn:zimbraAdmin"/>')
        parse_zimbra_response(croot)
        cos_rows = []
        for c in croot.findall(f'.//{_A}cos'):
            a = _attrs_multi(c)
            cos_rows.append({"cos": c.get('name'),
                             "available": a.get("zimbraFeatureTwoFactorAuthAvailable"),
                             "required": a.get("zimbraFeatureTwoFactorAuthRequired"),
                             "methods_allowed": a.get("zimbraTwoFactorAuthMethodAllowed")})
        root = _admin(f"""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="accounts" limit="2000"
              attrs="zimbraTwoFactorAuthEnabled,zimbraFeatureTwoFactorAuthRequired,zimbraFeatureTwoFactorAuthAvailable,zimbraAppSpecificPassword,zimbraTwoFactorAuthMethodEnabled,zimbraAccountStatus">
              {dom}<query><![CDATA[(&{_SYSTEM_ACCOUNT_FILTER})]]></query></SearchDirectoryRequest>""")
        enabled, app_pw, overrides, total = [], [], [], 0
        for el in root.findall(f'.//{_A}account'):
            n = el.get('name') or ''
            if n.lower().startswith(('galsync', 'spam.', 'ham.', 'virus-quarantine')):
                continue
            total += 1
            a = _attrs_multi(el)
            if a.get("zimbraTwoFactorAuthEnabled") == "TRUE":
                enabled.append({"account": n, "methods": _as_list(a.get("zimbraTwoFactorAuthMethodEnabled")) or None})
            if a.get("zimbraAppSpecificPassword"):
                app_pw.append({"account": n, "app_passwords": len(_as_list(a.get("zimbraAppSpecificPassword")))})
            if a.get("zimbraFeatureTwoFactorAuthRequired") or a.get("zimbraFeatureTwoFactorAuthAvailable"):
                overrides.append({"account": n, "required": a.get("zimbraFeatureTwoFactorAuthRequired"),
                                  "available": a.get("zimbraFeatureTwoFactorAuthAvailable")})
        return tool_response({"status": "success", "accounts_checked": total,
                              "accounts_with_2fa": enabled, "accounts_without_2fa": total - len(enabled),
                              "accounts_with_app_passwords": app_pw, "account_overrides": overrides or None,
                              "cos_settings": cos_rows,
                              "note": "App-specific passwords log in without the second factor (IMAP/SMTP/ActiveSync clients).",
                              "display_message": f"2FA on {len(enabled)}/{total} accounts; {len(app_pw)} with app-specific passwords"})
    except Exception as e:
        return tool_response({"status": "error", "message": f"getTwoFactorStatus failed: {e}"})



def _mailbox_stats_server() -> str:
    try:
        return _resolve_server(None, "mailbox")["name"]
    except Exception:
        return urlparse(zimbra_config.admin_url or '').hostname or 'unknown'


def _cos_inheritance_check(query: str) -> Dict[str, Any]:
    """COS whose own values match an account filter: their accounts inherit the value."""
    try:
        root = _admin(f"""<SearchDirectoryRequest xmlns="urn:zimbraAdmin" types="coses" limit="200" attrs="cn">
                          <query><![CDATA[{query}]]></query></SearchDirectoryRequest>""")
        names = [c.get('name') for c in root.findall(f'.//{_A}cos')]
    except Exception:
        return {}
    if not names:
        return {"cos_matching_filter": []}
    return {"cos_matching_filter": names,
            "inheritance_warning": (f"COS {', '.join(names)} match this filter themselves. Accounts in those COS "
                                    "that have no value of their own inherit it but are NOT in results. "
                                    "Use countAccountByCOS for how many, getEffectiveAttr to check one account.")}


@admin_only_tool()
def getGrants(target_type: str = "account",
              target_name: Optional[str] = None,
              grantee_type: Optional[str] = None,
              grantee_name: Optional[str] = None) -> str:
    """Get permission grants (ACLs) for access control auditing.

    Args:
        target_type: Resource type. Values: "account", "domain", "dl", "cos", "server", "calresource", "global". Default: "account".
        target_name: Resource name. Example: "user@example.com" (account), "example.com" (domain). Default: every domain/cos/server when target_type is one of those; "global" needs no name; account/dl/calresource need target_name or grantee_name.
        grantee_type: Grantee type filter. Values: "usr", "grp", "dom", "all", "pub", "guest". Default: "usr" when grantee_name is given.
        grantee_name: Grantee name. Example: "admin@example.com". Without target_name, returns this grantee's grants everywhere.
    """
    if target_name or target_type in ("global", "config"):
        return _getGrants_single(target_type, target_name, grantee_type, grantee_name)
    if target_type in ("domain", "cos", "server"):
        try:
            req = {"domain": "GetAllDomainsRequest", "cos": "GetAllCosRequest", "server": "GetAllServersRequest"}[target_type]
            root = query_zimbra_api(f'<{req} xmlns="urn:zimbraAdmin"/>')
            parse_zimbra_response(root)
            names = [e.get('name') for e in root.findall(f'.//{_A}{target_type}') if e.get('name')]
            grants, errors = [], []
            for n in names[:200]:
                part = json.loads(_getGrants_single(target_type, n, grantee_type, grantee_name))
                if part.get("status") == "success":
                    grants += part.get("grants", [])
                else:
                    errors.append({"target": n, "error": part.get("message")})
            return tool_response({"status": "success", "target_type": target_type, "targets_checked": len(names[:200]),
                                  "grants": grants, "count": len(grants), "errors": errors or None,
                                  "display_message": f"Found {len(grants)} grants on {len(names[:200])} {target_type}(s)"})
        except Exception as e:
            return tool_response({"status": "error", "message": f"Failed to get grants: {e}"})
    if grantee_name:
        return _getGrants_single(target_type, None, grantee_type, grantee_name)
    return tool_response({"status": "error",
                          "message": f"target_type '{target_type}' needs target_name (e.g. user@example.com), "
                                     "or give grantee_name to list one grantee's grants everywhere. "
                                     "For all admin and login-as grants use auditPrivilegedAccounts."})

# ======================= CLI Argument Parser =======================

def parse_cli_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='Zimbra Collaboration MCP Server - FastMCP Integration',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Usage Examples:

  Admin Mode (full access, 49 tools):
    python3 mcp_zimbra.py \\
      --admin-url https://mail.example.com:7071/service/admin/soap \\
      --admin-user admin@example.com \\
      --admin-pass password

  User Mode (personal mailbox, 18 tools):
    python3 mcp_zimbra.py \\
      --mail-url https://mail.example.com \\
      --user-email user@example.com \\
      --user-pass password

  Environment Variables:
    Admin: ZIMBRA_ADMIN_URL, ZIMBRA_ADMIN_USER, ZIMBRA_ADMIN_PASS
    User:  ZIMBRA_MAIL_URL, ZIMBRA_USER_EMAIL, ZIMBRA_USER_PASS
        """
    )

    admin_group = parser.add_argument_group('Zimbra Admin API Configuration')
    admin_group.add_argument('--admin-url', help='Admin SOAP API URL')
    admin_group.add_argument('--admin-user', help='Admin username')
    admin_group.add_argument('--admin-pass', help='Admin password')
    admin_group.add_argument('--mail-url',
                             help='Web client base URL for REST API (e.g. https://mail.example.com). Auto-detected if not set.')

    user_group = parser.add_argument_group('User Mode Configuration')
    user_group.add_argument('--user-email', help='User email for user mode authentication')
    user_group.add_argument('--user-pass', help='User password for user mode authentication')

    feature_group = parser.add_argument_group('Feature Toggles')
    feature_group.add_argument('--enable-mail-read', type=lambda x: x.lower() in ('true', '1', 'yes'),
                               help='Enable mail read tools: searchMail, getMailDetail, getConversation, listFolders, getMailAttachment (default: false)')

    conn_group = parser.add_argument_group('Connection Settings')
    conn_group.add_argument('--use-ssl', type=lambda x: x.lower() in ('true', '1', 'yes'),
                           help='Enable SSL verification (default: true)')

    perf_group = parser.add_argument_group('Performance Settings')
    perf_group.add_argument('--cache-duration', type=int,
                           help='Cache duration in seconds (default: 300)')
    perf_group.add_argument('--request-timeout', type=int,
                           help='Request timeout in seconds (default: 30)')
    perf_group.add_argument('--retry-attempts', type=int,
                           help='Retry attempts for failed requests (default: 3)')

    trace_group = parser.add_argument_group('Mail Tracing (jt_zmmsgtrace) Configuration')
    trace_group.add_argument('--jt-zmmsgtrace-url',
                            help='jt_zmmsgtrace base URL (default: http://localhost)')
    trace_group.add_argument('--jt-zmmsgtrace-port', type=int,
                            help='jt_zmmsgtrace port (default: 8989)')
    trace_group.add_argument('--jt-zmmsgtrace-api-key',
                            help='jt_zmmsgtrace API key (required for mail tracing)')

    transport_group = parser.add_argument_group('MCP Transport Settings')
    transport_group.add_argument('--transport', choices=['stdio', 'sse', 'streamable-http'],
                                default='stdio',
                                help='Transport mode (default: stdio)')
    transport_group.add_argument('--host', default='127.0.0.1',
                                help='HTTP listen host for streamable-http (default: 127.0.0.1)')
    transport_group.add_argument('--port', type=int, default=8000,
                                help='HTTP listen port for streamable-http (default: 8000)')
    transport_group.add_argument('--api-key', '-k',
                                default=os.environ.get('MCP_API_KEY', ''),
                                help='API key for SSE/HTTP authentication (or set MCP_API_KEY env var)')

    return parser.parse_args()

# ======================= Main Entry Point =======================

if __name__ == "__main__":
    cli_args = parse_cli_arguments()

    zimbra_config = ZimbraConfig(cli_args)

    memory_cache = MemoryCache(zimbra_config.cache_duration)
    setup_http_session()

    logger.info("=" * 80)
    logger.info("Zimbra Collaboration MCP Server v1.18.0")
    logger.info("=" * 80)

    # Calculate tool count based on feature toggles
    mail_read_count = 25 if zimbra_config.enable_mail_read else 0
    if zimbra_config.auth_mode == "user":
        tool_count = 15 + mail_read_count  # 15 base + mail_read
        logger.info(f"Available Tools ({tool_count} total, user mode: {zimbra_config.user_email}):")
        if zimbra_config.enable_mail_read:
            logger.info("  Mail Read: searchMail, getMailDetail, getConversation,")
            logger.info("             getMailAttachment, listFolders")
            logger.info("  Mail+: getMailDetails, getAttachmentText, waitForMail")
            logger.info("  Calendar: searchCalendar, getAppointment, createAppointment, updateAppointment,")
            logger.info("            deleteAppointment")
            logger.info("  Tasks: searchTasks, getTask, createTask, updateTask, moveTask, deleteTask,")
            logger.info("         listTaskFolders, createTaskFolder, listTags, createTag")
        else:
            logger.info("  Mail Read: DISABLED (set ZIMBRA_ENABLE_MAIL_READ=true to enable)")
        logger.info("  Mail Write: saveDraft, listDrafts, deleteDraft, searchContacts")
        logger.info("  Directory: searchGal")
        logger.info("  Trace: jt_zmmsgtrace_search_by_sender/recipient/message_id/")
        logger.info("         host/time, jt_zmmsgtrace_search")
        logger.info("  System: health_check, clear_cache, cache_stats, getVersionInfo")
    else:
        tool_count = 61 + mail_read_count + (2 if zimbra_config.enable_mail_read else 0)  # 61 base + mail_read + cross-mailbox
        logger.info(f"Available Tools ({tool_count} total, admin mode):")
        logger.info("  Account: getAccountInfo, getAccountQuota, getAccountAliases,")
        logger.info("           unlockAccount, getAllAccounts, getAccountCount")
        logger.info("  DL: getDLInfo, getDLMembers, getAllDistributionLists,")
        logger.info("      getDLMembership")
        logger.info("  Queue: getQueueStat, getQueueList, searchMailQueue")
        logger.info("  Stats: getMailboxStats, getQuotaUsage")
        logger.info("  Server: getServerList, getServerStatus, getActiveSessions")
        logger.info("  Domain/COS: getDomainList, getDomainInfo, getCOSList,")
        logger.info("              getCOSInfo, countAccountByCOS")
        logger.info("  Rights: getGrants, checkRight, getDelegates")
        logger.info("  Bulk Audit: getAllDelegations, getAllForwardings,")
        logger.info("              getAllOutOfOffice, getInactiveAccounts, searchByAttribute")
        logger.info("  Security: endSessions, lockAccount, setPasswordMustChange, searchLoginHistory,")
        logger.info("            auditPrivilegedAccounts, getEffectiveAttr")
        logger.info("  Admin+: getGlobalConfig, getServerConfig, getPatchLevel, getCertificateInfo,")
        logger.info("          queueAction, getServerStats, getLicenseInfo, getBackupStatus, getTwoFactorStatus")
        if zimbra_config.enable_mail_read:
            logger.info("  Cross-mailbox: searchAllMailboxes, removeMessages")
        if zimbra_config.enable_mail_read:
            logger.info("  Mail Read: searchMail, getMailDetail, getConversation,")
            logger.info("             getMailAttachment, listFolders")
            logger.info("  Mail+: getMailDetails, getAttachmentText, waitForMail")
            logger.info("  Calendar: searchCalendar, getAppointment, createAppointment, updateAppointment,")
            logger.info("            deleteAppointment")
            logger.info("  Tasks: searchTasks, getTask, createTask, updateTask, moveTask, deleteTask,")
            logger.info("         listTaskFolders, createTaskFolder, listTags, createTag")
        else:
            logger.info("  Mail Read: DISABLED (set ZIMBRA_ENABLE_MAIL_READ=true to enable)")
        logger.info("  Mail Write: saveDraft, listDrafts, deleteDraft, searchContacts")
        logger.info("  Directory: searchGal")
        logger.info("  Trace: jt_zmmsgtrace_search_by_sender/recipient/message_id/")
        logger.info("         host/time, jt_zmmsgtrace_search")
        logger.info("  System: health_check, clear_cache, cache_stats, getVersionInfo")
    logger.info("=" * 80)
    # Transport configuration
    transport_mode = getattr(cli_args, 'transport', 'stdio') or 'stdio'
    http_host = getattr(cli_args, 'host', '127.0.0.1') or '127.0.0.1'
    http_port = getattr(cli_args, 'port', 8000) or 8000
    api_key = getattr(cli_args, 'api_key', '') or ''

    logger.info(f"Configuration:")
    logger.info(f"  Cache: {zimbra_config.cache_duration}s | Timeout: {zimbra_config.request_timeout}s")
    logger.info(f"  Retries: {zimbra_config.retry_attempts} | SSL: {zimbra_config.use_ssl}")
    logger.info(f"  Mail Read: {'enabled' if zimbra_config.enable_mail_read else 'disabled'}")
    logger.info(f"  Transport: {transport_mode}" +
                (f" ({http_host}:{http_port})" if transport_mode in ('sse', 'streamable-http') else ''))
    if api_key and transport_mode in ('sse', 'streamable-http'):
        logger.info(f"  API Key: enabled")
    logger.info("=" * 80)

    if transport_mode == 'stdio':
        mcp_server.run()

    elif transport_mode in ('sse', 'streamable-http'):
        import hmac
        import uvicorn
        from starlette.applications import Starlette
        from starlette.responses import JSONResponse

        _HTTP_MODE = True  # attachments are handed out as one-time /dl/ links
        if transport_mode == 'sse':
            # Legacy SSE (/sse + /messages/) for existing clients, plus Streamable HTTP
            # (/mcp) on the same port. SSE clients that auto-reconnect after a drop get a
            # fresh session without re-sending `initialize`, and every call then fails with
            # -32602; clients that can should use /mcp instead.
            sse = mcp_server.sse_app()
            http = mcp_server.streamable_http_app()
            app = Starlette(routes=list(sse.routes) + list(http.routes) + [_download_route()],
                            lifespan=http.router.lifespan_context)
        else:
            app = mcp_server.streamable_http_app()
            app.router.routes.append(_download_route())

        if api_key:
            # Plain ASGI middleware: BaseHTTPMiddleware breaks on streaming responses and
            # raised an AssertionError every time an SSE connection closed.
            class APIKeyAuthMiddleware:
                def __init__(self, inner):
                    self.inner = inner

                async def __call__(self, scope, receive, send):
                    # /dl/<token>/... links: the random token is the credential
                    if scope["type"] == "http" and not scope["path"].startswith("/dl/"):
                        auth_header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
                        token = auth_header[7:] if auth_header.startswith("Bearer ") else auth_header
                        if not hmac.compare_digest(token.encode(), api_key.encode()):
                            response = JSONResponse(
                                {"error": "Unauthorized", "message": "Invalid or missing API key"},
                                status_code=401
                            )
                            await response(scope, receive, send)
                            return
                    await self.inner(scope, receive, send)
            app = APIKeyAuthMiddleware(app)

        uvicorn.run(app, host=http_host, port=http_port)
