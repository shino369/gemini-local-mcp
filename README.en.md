# gemini-local-mcp

**[繁體中文 (台灣)](README.md) | English**

A **single-process, security-hardened local MCP server** with built-in **OAuth 2.1 + PKCE** designed for connecting **Google Gemini (Web / Desktop Custom Apps)** to your local PC (**Windows, macOS, and Linux**) over **Tailscale Funnel**.

## Why this exists

Existing setups either:

- **Over-expose the host** (e.g., an unauthenticated `supergateway` on `127.0.0.1:8010`, open Dynamic Client Registration, `npx -y` on every startup, plaintext token storage, unrestricted Desktop Commander tools including `set_config_value`), or
- **Over-engineer for daily use** (e.g., requiring WSL2 + Docker containers that block native PowerShell/macOS/Linux tools and local git repositories).

`gemini-local-mcp` takes the middle path: **one Node.js process, two pinned runtime dependencies (`@modelcontextprotocol/sdk` + `zod`), fail-closed security defaults, and a 2-minute cross-platform setup.**

## Key Features

- **Single process, zero `supergateway`, zero `npx -y`**: OAuth 2.1 gateway and stateless Streamable HTTP MCP server share one process bound strictly to `127.0.0.1:8020`.
- **Cross-platform (Windows / macOS / Linux)**: First-class launchers and security verification scripts for PowerShell (`scripts/*.ps1`) and Bash (`scripts/*.sh`), plus optional Task Scheduler, systemd, and launchd installers.
- **Three security profiles (`settings.json`)**:
  - `readonly` — exposes only `list_files`, `read_file`, and `search_files` inside `allowedRoots`.
  - `workspace` _(default)_ — adds `edit_file`, `write_file`, and pre-approved `run_task` commands inside `allowedRoots`. `run_shell` is disabled by default and metacharacter-restricted if enabled.
  - `power` — Claude Code–style `bypassPermissions` workflow with `permissions.deny` always taking precedence, plus non-overridable hardcoded protections.
- **Non-overridable defense in depth**:
  - Server config/secrets/state directory (`~/.gemini-local-mcp`) and install directory (`dist/cli.js`, `scripts/`) are hardcoded off-limits across all tools and profiles.
  - Symlink/junction-aware path resolution (`realpath` with non-existent leaf parent walk), `.git/` write protection, mixed-slash UNC / ADS / trailing dot-space / reserved-device blocking, and hardcoded sensitive file/directory blocks (`.env`, `*.pem`, `*.key`, `.ssh/`, `.aws/`, `credentials.json`, `secrets.json`, `store.json`, browser credential stores).
  - Hardened default `git` tasks (`-c core.fsmonitor=false -c core.hooksPath=/dev/null`), sanitized child-process environment (strips `*SECRET*`, `*TOKEN*`, `*KEY*`, `MCP_*`, cloud credentials), timeout + process-tree termination.
  - No `set_config_value` or self-modification tool exists.
- **Gemini-compatible OAuth 2.1**:
  - Fixed pre-registered client by default (`POST /oauth/register` returns `404`; optional constrained DCR mode available via `oauth.allowDcr: true`, and paired DCR clients keep working after you switch `allowDcr` back to `false`).
  - Supports Gemini's dynamic callback URLs (`https://oauth-redirect.googleusercontent.com/r/*`, `https://gemini.google.com/*`) with strict validation, plus optional exact-URI pinning.
  - Serves RFC 9728 metadata on both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`.
  - Mandatory PKCE `S256`, `state`, RFC 9207 `iss`, RFC 8707 `resource` validation, scope enforcement (`mcp:read` vs `mcp:write`), single-use auth codes, CSRF-bound approval page, rate-limited `owner_code`, and optional trusted-host one-click re-approval cookie.
  - SHA-256 hashed persistence (zero plaintext tokens/secrets on disk), live reload on `revoke-all`/`rotate-secrets`, RFC 7009 `/oauth/revoke`, and Refresh Token Rotation with child-invalidation grace window + family-wide replay revocation.
- **On-demand Tailscale Funnel launcher (`scripts/session.ps1` / `scripts/session.sh`)**: Starts the server + `tailscale funnel --bg <port>`, and automatically runs `tailscale funnel --https=443 off` when you press `Ctrl+C`.

## Quick Start

Prerequisites: **Node.js 22.12+**, **pnpm**, and **Tailscale** logged in.

### Windows (PowerShell)

```powershell
# 1. Install pinned dependencies and build
pnpm install
pnpm build

# 2. Initialize config and credentials (auto-detects your Tailscale *.ts.net host)
node dist/cli.js init --root "C:\Users\<you>\Documents\Github" --profile workspace

# 3. Verify configuration
node dist/cli.js doctor

# 4. Start an on-demand session (auto-closes Tailscale Funnel on Ctrl+C)
pwsh -File .\scripts\session.ps1
```

In another terminal, run the live security smoke check (works on both Windows PowerShell 5.1 and PowerShell 7):

```powershell
pwsh -File .\scripts\verify-security.ps1
```

### macOS / Linux (Bash)

```bash
# 1. Install pinned dependencies and build
pnpm install
pnpm build

# 2. Initialize config and credentials (auto-detects your Tailscale *.ts.net host)
node dist/cli.js init --root "$HOME/projects" --profile workspace

# 3. Verify configuration
node dist/cli.js doctor

# 4. Start an on-demand session (auto-closes Tailscale Funnel on Ctrl+C)
./scripts/session.sh
```

In another terminal, run the live security smoke check:

```bash
./scripts/verify-security.sh
```

### Connecting from Gemini (Web / Desktop)

1. Open **Gemini** → **Settings** → **Connected Apps** → **Custom Apps** → **Create custom app**.
2. Enter your **MCP Server URL**: `https://<machine>.<tailnet>.ts.net/mcp`.
3. Open **Additional settings** and paste the **Client ID** and **Client Secret** printed by `init`.
4. Proceed to the approval page and enter your **Owner Code**.
5. Save the app and mention `@<AppName>` in a new Gemini chat to use it.

> **Tip (DCR fallback):** If your Gemini UI tier does not show manual Client ID/Secret fields, temporarily set `"allowDcr": true` in `~/.gemini-local-mcp/settings.json` (`maxDcrClients: 1`, restricted strictly to Google redirect patterns), complete pairing once, and set `"allowDcr": false` again — the already-paired client continues working normally.

## Security Profiles & `settings.json`

Your config lives in `~/.gemini-local-mcp/settings.json` (protected by NTFS ACL on Windows / `0700` on macOS & Linux).

| Profile                 | Exposed Tools                                                                          | Path Scope                                                    | Shell (`run_shell`)                                         |
| :---------------------- | :------------------------------------------------------------------------------------- | :------------------------------------------------------------ | :---------------------------------------------------------- |
| `readonly`              | `list_files`, `read_file`, `search_files`                                              | `allowedRoots` only                                           | Disabled                                                    |
| `workspace` _(default)_ | Above + `edit_file`, `write_file`, `run_task` (+ `run_shell` if `shell.enabled: true`) | `allowedRoots` only                                           | Off by default; allowlist without metacharacters if enabled |
| `power`                 | All tools (when `shell.enabled: true`)                                                 | `allowedRoots` if set; otherwise local minus hardcoded blocks | Enabled with hardcoded + `permissions.deny` always enforced |

### CLI Reference

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

## Always-On Service (Optional)

Prefer `scripts/session.ps1` / `scripts/session.sh` so your PC is only reachable while you actively use Gemini. If you need an always-on background service:

- **Windows (Task Scheduler):**
  ```powershell
  pwsh -File .\scripts\install-task.ps1
  # Remove:
  pwsh -File .\scripts\uninstall-task.ps1
  ```
- **Linux (`systemd --user`):**
  ```bash
  ./scripts/install-systemd.sh
  # Remove:
  ./scripts/uninstall-systemd.sh
  ```
- **macOS (`launchd`):**
  ```bash
  ./scripts/install-launchd.sh
  # Remove:
  ./scripts/uninstall-launchd.sh
  ```

## Incident Response / Kill Switch

```bash
# 1. Immediately close internet exposure
tailscale funnel --https=443 off

# 2. Revoke all tokens and rotate client secret + owner code + cookie key
#    (running servers reload store.json / secrets.json automatically)
node dist/cli.js rotate-secrets
```

See [SECURITY.md](SECURITY.md) for the full threat model and security controls.
