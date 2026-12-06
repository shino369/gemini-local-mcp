# gemini-local-mcp

**[中文](README.md) | English**

A local MCP server with built-in **OAuth 2.1 + PKCE** that lets you control your computer (**Windows, macOS, or Linux**) from **Google Gemini (Web / Desktop Custom Apps)** over **Tailscale Funnel** — handy for keeping work moving when your **Antigravity** usage runs out.

## Features

- **Control your PC from Gemini**: Inspect and search files (`list_files`, `read_file`, `search_files`), edit or create code and docs (`edit_file`, `write_file`), run pre-approved commands (`run_task`), and optionally run local shell commands (`run_shell`).
- **Single-process & lightweight**: Runs OAuth 2.1 authentication and the stateless Streamable HTTP MCP server in one Node.js process with only two pinned runtime dependencies (`@modelcontextprotocol/sdk` and `zod`) — no `supergateway`, no Python proxy, and no `npx -y`.
- **Three security profiles (`settings.json`)**:
  - `readonly`: `list_files`, `read_file`, and `search_files` inside `allowedRoots` only.
  - `workspace` _(default)_: Adds `edit_file`, `write_file`, and pre-approved `run_task` commands inside `allowedRoots`. `run_shell` stays off by default.
  - `power`: Claude Code–style `bypassPermissions` workflow where `permissions.deny` and hardcoded protections still apply.
- **Cross-platform scripts**: On-demand session launchers (`scripts/session.ps1` / `scripts/session.sh`), live security smoke checks (`scripts/verify-security.ps1` / `scripts/verify-security.sh`), and optional background service installers (Windows Task Scheduler, Linux `systemd`, macOS `launchd`).
- **Gemini-ready OAuth 2.1**: Supports Gemini's dynamic callback URLs (`https://oauth-redirect.googleusercontent.com/r/*`, `https://gemini.google.com/*`), RFC 9728 metadata on both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`, mandatory PKCE `S256`, RFC 9207 `iss`, RFC 8707 `resource`, and RFC 7009 `/oauth/revoke`.

## Security Considerations

Exposing local machine actions to an online AI introduces two main risks: unauthorized internet access and indirect prompt injection after authentication. `gemini-local-mcp` mitigates both by default:

- **Transport & HTTP boundary**: Binds strictly to `127.0.0.1:8020` (fail-closed against non-loopback binds). Eliminates any unauthenticated localhost bridge port (`supergateway`), validates `Host` and `Origin` against strict allowlists, and never returns `Access-Control-Allow-Origin: *`.
- **Authentication & token hygiene**: Dynamic Client Registration (`POST /oauth/register`) is disabled by default (`404`); every `/mcp` request requires a valid OAuth Bearer token with enforced scopes (`mcp:read` / `mcp:write`). Secrets and tokens are stored only as SHA-256 hashes, `owner_code` approval is CSRF-protected and rate-limited, and Refresh Token Rotation revokes the entire token family if replay is detected.
- **Non-overridable tool guardrails**:
  - The server's own config/secrets folder (`~/.gemini-local-mcp`) and install directory (`dist/cli.js`, `scripts/`) are hardcoded off-limits across all tools and profiles.
  - Path resolution follows symlinks/junctions (`realpath`), blocks `.git/` tampering, blocks Windows path tricks (mixed-slash UNC, ADS, trailing dots/spaces, reserved device names), and blocks sensitive files/folders (`.env`, `*.pem`, `*.key`, `.ssh/`, `.aws/`, `credentials.json`, `secrets.json`, `store.json`, browser credential files).
  - Default `git` tasks disable `core.fsmonitor` and hooks; child processes run with sanitized environment variables (`*SECRET*`, `*TOKEN*`, `*KEY*`, `MCP_*`, and cloud credentials stripped) and process-tree timeout cleanup. No `set_config_value` or self-modification tool exists.
- **Recommended operating practices**:
  - Use `scripts/session.ps1` / `scripts/session.sh` instead of keeping Tailscale Funnel open 24/7 — pressing `Ctrl+C` automatically runs `tailscale funnel --https=443 off`.
  - Keep `profile: "workspace"` with `shell.enabled: false` for everyday tasks. Enabling `power` mode / `run_shell` trades strict containment for convenience; avoid browsing untrusted external pages in the same Gemini chat that has write or shell access.
  - If you suspect a leak, run `tailscale funnel --https=443 off` and `node dist/cli.js rotate-secrets` (running servers pick up revoked/rotated files automatically).

See [SECURITY.md](SECURITY.md) for the full threat model.

## How to Use

Prerequisites: **Node.js 22.12+**, **pnpm**, and **Tailscale** logged in.

### 1. Install and initialize

**Windows (PowerShell):**

```powershell
pnpm install
pnpm build
node dist/cli.js init --root "C:\Users\<you>\the-dir-you-want-gemini-to-access" --profile workspace
node dist/cli.js doctor
```

**macOS / Linux (Bash):**

```bash
pnpm install
pnpm build
node dist/cli.js init --root "$HOME/the-dir-you-want-gemini-to-access" --profile workspace
node dist/cli.js doctor
```

`init` auto-detects your Tailscale `*.ts.net` hostname, creates `~/.gemini-local-mcp/settings.json` and hashed credentials (`secrets.json`), locks down folder permissions (NTFS ACL on Windows, `0700` on macOS/Linux), and prints your one-time **Client ID**, **Client Secret**, and **Owner Code**.

### 2. Start an on-demand session

**Windows:**

```powershell
pwsh -File .\scripts\session.ps1
```

**macOS / Linux:**

```bash
./scripts/session.sh
```

Press `Ctrl+C` when finished — Tailscale Funnel closes automatically.

_(Optional)_ Verify the running server from a second terminal:

```powershell
# Windows (PowerShell 5.1 or 7)
pwsh -File .\scripts\verify-security.ps1
```

```bash
# macOS / Linux
./scripts/verify-security.sh
```

### 3. Connect from Gemini (Web / Desktop)

1. Open **Gemini** → **Settings** → **Connected Apps** → **Custom Apps** → **Create custom app**.
2. Set **MCP Server URL** to `https://<machine>.<tailnet>.ts.net/mcp`.
3. Open **Additional settings** and paste the **Client ID** and **Client Secret** from step 1.
4. Approve the connection on the consent page using your **Owner Code**.
5. Save the app, then mention `@<AppName>` in a new Gemini chat to start working.

> **DCR fallback:** If your Gemini UI does not show manual Client ID/Secret fields, temporarily set `"allowDcr": true` in `~/.gemini-local-mcp/settings.json` (`maxDcrClients: 1`, restricted to Google redirect patterns), pair once, and set `"allowDcr": false` again — the paired client keeps working.

### 4. Profiles & CLI reference

| Profile                 | Exposed Tools                                                                          | Path Scope                                                    | Shell (`run_shell`)                                         |
| :---------------------- | :------------------------------------------------------------------------------------- | :------------------------------------------------------------ | :---------------------------------------------------------- |
| `readonly`              | `list_files`, `read_file`, `search_files`                                              | `allowedRoots` only                                           | Disabled                                                    |
| `workspace` _(default)_ | Above + `edit_file`, `write_file`, `run_task` (+ `run_shell` if `shell.enabled: true`) | `allowedRoots` only                                           | Off by default; allowlist without metacharacters if enabled |
| `power`                 | All tools (when `shell.enabled: true`)                                                 | `allowedRoots` if set; otherwise local minus hardcoded blocks | Enabled with hardcoded + `permissions.deny` enforced        |

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

### 5. Optional always-on background service

If you need always-on access instead of `session.ps1` / `session.sh`:

- **Windows (Task Scheduler):** `pwsh -File .\scripts\install-task.ps1` (remove: `uninstall-task.ps1`)
- **Linux (`systemd --user`):** `./scripts/install-systemd.sh` (remove: `uninstall-systemd.sh`)
- **macOS (`launchd`):** `./scripts/install-launchd.sh` (remove: `uninstall-launchd.sh`)

### Emergency kill switch

```bash
tailscale funnel --https=443 off
node dist/cli.js rotate-secrets
```
