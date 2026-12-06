# Security Architecture & Threat Model

`gemini-local-mcp` exposes local machine capabilities to Google Gemini over Tailscale Funnel. Because the endpoint is reachable from the public internet and driven by an LLM that may process untrusted external content, security is enforced across four layers.

## 1. HTTP & Transport Boundary (`src/security/httpGuard.ts`)

- **Loopback-only binding**: Refuses to start on non-loopback addresses (`0.0.0.0`, LAN IPs) unless `allowNonLoopback: true` is explicitly configured.
- **No unauthenticated local bridge**: OAuth and MCP run in one Node.js process, eliminating the DNS Rebinding bypass against a localhost `supergateway` port.
- **Strict `Host` & `Origin` allowlists**: Rejects unknown `Host` headers and cross-origin browser requests with `403`. Permits only the server's own public/local origin (required for browser `POST /oauth/authorize`) and `https://gemini.google.com`. Never sends `Access-Control-Allow-Origin: *`.
- **Body & timeout limits**: Enforces `maxBodyBytes` (default 1 MiB, returns `413`), HTTP request/header timeouts, and standard security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).

## 2. OAuth 2.1 Authentication & Token Lifecycle (`src/oauth/`)

- **Pre-registered client by default**: Dynamic Client Registration (`/oauth/register`) is disabled (`404`) and omitted from RFC 8414 metadata unless explicitly enabled. When enabled, DCR is rate-limited, capped (`maxDcrClients: 1` by default), and restricted to allowed Google redirect patterns.
- **No static master bearer**: Every `POST`, `GET`, and `DELETE` to `/mcp` requires a valid OAuth access token.
- **Mandatory PKCE `S256` & `state`**: `plain` is rejected; authorization codes are single-use (5-minute TTL) and bound to `client_id` and exact `redirect_uri`. RFC 9207 `iss` is returned on redirect.
- **Approval page hardening**:
  - `owner_code` rate-limited with a monotonic clock (`performance.now()`), default 5 failures per 5 minutes → `429 Retry-After`.
  - Cookie-bound HMAC CSRF token (`csrf-v2`), `Content-Security-Policy` with `frame-ancestors 'none'`, and `X-Frame-Options: DENY`.
  - Optional one-click re-approval cookie (`HttpOnly; Secure; SameSite=Lax; Path=/oauth`) is honored **only** for exact hosts listed in `trustedOneClickHosts`.
- **Hashed persistence**: `secrets.json` and `store.json` never store plaintext `client_secret`, `owner_code`, authorization codes, access tokens, or refresh tokens — only SHA-256 digests compared via `crypto.timingSafeEqual`.
- **Refresh Token Rotation with replay detection**: Rotating a refresh token issues a new pair within the same `familyId` and retains the previous hash briefly (default 30s grace for one transient network retry). Any replay after the grace window (or second replay) immediately revokes the entire token family.
- **Revocation**: Supports RFC 7009 `POST /oauth/revoke` and CLI kill switches (`revoke-all`, `rotate-secrets`).

## 3. Tool & Execution Boundary (`src/security/pathGuard.ts`, `permissions.ts`, `envSanitizer.ts`)

- **Hardcoded server self-protection**: The server's own data directory (`settings.json`, `secrets.json`, `store.json`, `audit.jsonl`) and install directory (`dist/cli.js`, `scripts/`) cannot be read, listed, searched, edited, written, or used as `cwd` by file/task tools under any profile. In `run_shell`, text-based checks for these paths are **best-effort** (see §4).
- **No self-configuration tool**: There is no `set_config_value` or equivalent tool.
- **Path normalization & symlink defense**: Canonicalizes paths with `fs.realpathSync.native` (resolving symlinks/junctions, canonical macOS APFS casing, and Windows 8.3 short names while walking to the deepest existing ancestor for new writes), blocks UNC paths, Windows Alternate Data Streams, reserved Windows device names, directory prefix collisions (`C:\mcp` vs `C:\mcp-other`), and sensitive files/directories (`.env`, `*.pem`, `*.key`, `.ssh/`, `.aws/`, `credentials.json`, browser credential files).
- **Shell guardrails (best-effort)**: Splits compound commands across `&&`, `||`, `;`, `|`, newlines, `$(...)`, and backticks before evaluating hardcoded blocks and `permissions.deny` rules. Blocks common patterns like PowerShell `-EncodedCommand` prefix variants (`-e`, `-ec`, `-en`, `-enc`, ...), `iex`, and download-to-shell pipes. Because these checks operate on command text, shell wildcards/globbing (e.g. `cat ~/.gemini-local-m?p/secret?.json`) or variable expansion can bypass them when an unrestricted shell is enabled.
- **Sanitized child environment**: `run_task` and `run_shell` strip all secret-like and cloud/AI provider variables (`*SECRET*`, `*TOKEN*`, `*KEY*`, `AWS_*`, `GITHUB_*`, `MCP_*`, etc.) before spawning child processes.
- **Resource & OOM limits**: `read_file` checks file size via `stat` and rejects binary files before reading; `run_shell`/`run_task` cap combined stdout+stderr and terminate the entire process tree (`taskkill /T /F` on Windows) on timeout.

## 4. Operational Trade-offs & Honest Limits

- **`power` mode with `run_shell` enabled**: Like Claude Code's `--dangerously-skip-permissions` + `settings.json`, pattern-based shell deny rules are best-effort only — they prevent accidental damage and common exploit patterns, but cannot guarantee containment against indirect prompt injection when a general-purpose shell is enabled. In particular, an arbitrary shell command in `power` mode can use globbing or variable expansion to read `~/.gemini-local-mcp/secrets.json` (including the plaintext `cookieSecret`) or modify `settings.json`.
- **Recommended operating posture**:
  1. Keep `profile: "workspace"` with `shell.enabled: false` and explicit `tasks` for everyday use.
  2. Avoid browsing untrusted web pages inside the same Gemini session that has local write/shell access.
  3. Launch via `scripts/session.ps1` so Tailscale Funnel automatically closes the moment you finish working.

## 5. Audit Logging

All HTTP guard blocks, OAuth decisions, and tool invocations are recorded to `~/.gemini-local-mcp/audit.jsonl` with automatic redaction of Bearer tokens, secrets, cookies, and owner codes.
