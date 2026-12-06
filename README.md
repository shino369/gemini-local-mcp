# gemini-local-mcp

**繁體中文 (台灣) | [English](README.en.md)**

**單一程序、安全強化的本機 MCP 伺服器**，內建 **OAuth 2.1 + PKCE**。讓 **Google Gemini（網頁版 / 桌面版 Custom Apps）** 透過 **Tailscale Funnel** 安全連接本機（支援 **Windows、macOS、Linux**）。

## 為什麼需要這個專案

現有的做法通常落在兩個極端：

- **暴露過多本機權限**：例如在 `127.0.0.1:8010` 執行無驗證的 `supergateway`、開放無限制的動態用戶端註冊（DCR）、每次啟動都透過 `npx -y` 即時下載套件、以明文儲存 token，或直接開放不受限的 Desktop Commander 工具（甚至包含 `set_config_value`）。
- **日常使用過度複雜**：例如強制透過 WSL2 與 Docker 容器隔離，反而無法直接使用原生的 PowerShell、macOS / Linux 本機工具與本機 Git 專案。

`gemini-local-mcp` 取兩者平衡：**單一 Node.js 程序、僅 2 個鎖定版本的執行期相依套件（`@modelcontextprotocol/sdk` 與 `zod`）、預設 fail-closed 安全策略，以及 2 分鐘即可完成的跨平台設定。**

## 主要特色

- **單一程序，免 `supergateway`、免 `npx -y`**：將 OAuth 2.1 gateway 與無狀態的 Streamable HTTP MCP 伺服器整合在同一個程序，僅綁定本機 `127.0.0.1:8020`。
- **跨平台支援（Windows / macOS / Linux）**：完整提供 PowerShell（`scripts/*.ps1`）與 Bash（`scripts/*.sh`）的啟動及安全驗證腳本，並附帶工作排程器（Task Scheduler）、`systemd` 與 `launchd` 的選用安裝腳本。
- **三種安全設定檔（`settings.json`）**：
  - `readonly`：僅在 `allowedRoots` 範圍內開放 `list_files`、`read_file` 與 `search_files`。
  - `workspace`（_預設_）：額外開放 `allowedRoots` 內的 `edit_file`、`write_file` 與預先核准的 `run_task` 指令。`run_shell` 預設關閉，啟用時亦限制 shell 特殊字元（metacharacters）。
  - `power`：類似 Claude Code 的 `bypassPermissions` 工作流，但 `permissions.deny` 永遠優先，且寫死的底層防護無法覆寫。
- **無法覆寫的縱深防禦（Defense in Depth）**：
  - 伺服器的設定、金鑰與狀態目錄（`~/.gemini-local-mcp`）及安裝目錄（`dist/cli.js`、`scripts/`）在所有工具與設定檔中一律寫死禁止存取。
  - 路徑解析會追蹤 symlink 與 junction（透過 `realpath`，目標檔案尚未存在時也會向上檢查父目錄），並保護 `.git/` 不被寫入。同時封鎖混合斜線 UNC、ADS、尾端句點或空白與 Windows 保留裝置名稱，並寫死攔截敏感檔案與目錄（`.env`、`*.pem`、`*.key`、`.ssh/`、`.aws/`、`credentials.json`、`secrets.json`、`store.json` 與瀏覽器憑證儲存庫）。
  - 預設的 `git` 任務強制停用 `fsmonitor` 與 hooks（`-c core.fsmonitor=false -c core.hooksPath=/dev/null`）；執行子程序前會清除環境變數中的 `*SECRET*`、`*TOKEN*`、`*KEY*`、`MCP_*` 與雲端憑證，並支援逾時控制與終止整棵子程序樹。
  - 不提供 `set_config_value` 或任何可修改自身設定的工具。
- **相容 Gemini 的 OAuth 2.1 實作**：
  - 預設使用預先註冊的固定 Client（`POST /oauth/register` 直接回傳 `404`）。若有需要，可將 `oauth.allowDcr` 設為 `true` 開啟受限的 DCR 模式；配對完成後改回 `false`，已配對的 Client 仍可正常運作。
  - 支援 Gemini 的動態 callback URL（`https://oauth-redirect.googleusercontent.com/r/*`、`https://gemini.google.com/*`）並嚴格驗證，亦可進一步鎖定完全相符的 URI。
  - 同時於 `/.well-known/oauth-protected-resource` 與 `/.well-known/oauth-protected-resource/mcp` 提供 RFC 9728 metadata。
  - 強制要求 PKCE `S256`、`state`、RFC 9207 `iss` 與 RFC 8707 `resource` 驗證，並落實 scope 區分（`mcp:read` 與 `mcp:write`）、單次授權碼、防 CSRF 授權確認頁、`owner_code` 速率限制，以及選用的受信任主機一鍵重新核准 Cookie。
  - 磁碟儲存全面採用 SHA-256 雜湊（不留明文 token 或密鑰），執行 `revoke-all` / `rotate-secrets` 時會即時重載；支援 RFC 7009 `/oauth/revoke`，並實作 Refresh Token 輪換（含子 token 失效寬限期，偵測到重放攻擊時撤銷整個 token 家族）。
- **隨需啟動的 Tailscale Funnel 腳本（`scripts/session.ps1` / `scripts/session.sh`）**：一併啟動伺服器與 `tailscale funnel --bg <port>`，按下 `Ctrl+C` 結束時自動執行 `tailscale funnel --https=443 off` 關閉對外連線。

## 快速開始

事前需求：**Node.js 22.12+**、**pnpm**，以及已登入的 **Tailscale**。

### Windows（PowerShell）

```powershell
# 1. 安裝鎖定版本的套件並建置
pnpm install
pnpm build

# 2. 初始化設定與憑證（自動偵測 Tailscale *.ts.net 主機）
node dist/cli.js init --root "C:\Users\<you>\Documents\Github" --profile workspace

# 3. 檢查設定
node dist/cli.js doctor

# 4. 隨需啟動服務（按 Ctrl+C 自動關閉 Tailscale Funnel）
pwsh -File .\scripts\session.ps1
```

在另一個終端機執行即時安全檢查（同時支援 Windows PowerShell 5.1 與 PowerShell 7）：

```powershell
pwsh -File .\scripts\verify-security.ps1
```

### macOS / Linux（Bash）

```bash
# 1. 安裝鎖定版本的套件並建置
pnpm install
pnpm build

# 2. 初始化設定與憑證（自動偵測 Tailscale *.ts.net 主機）
node dist/cli.js init --root "$HOME/projects" --profile workspace

# 3. 檢查設定
node dist/cli.js doctor

# 4. 隨需啟動服務（按 Ctrl+C 自動關閉 Tailscale Funnel）
./scripts/session.sh
```

在另一個終端機執行即時安全檢查：

```bash
./scripts/verify-security.sh
```

### 從 Gemini（網頁版 / 桌面版）連線

1. 開啟 **Gemini** → **設定（Settings）** → **已連結的應用程式（Connected Apps）** → **自訂應用程式（Custom Apps）** → **建立自訂應用程式（Create custom app）**。
2. 在 **MCP Server URL** 欄位輸入：`https://<machine>.<tailnet>.ts.net/mcp`。
3. 展開 **其他設定（Additional settings）**，貼上 `init` 輸出的 **Client ID** 與 **Client Secret**。
4. 進入授權確認頁面並輸入你的 **Owner Code**。
5. 儲存應用程式後，在新的 Gemini 對話中輸入 `@<AppName>` 即可使用。

> **提示（DCR 備用方案）：** 如果你的 Gemini 方案介面未顯示手動輸入 Client ID / Client Secret 的欄位，可暫時將 `~/.gemini-local-mcp/settings.json` 中的 `"allowDcr"` 設為 `true`（預設 `maxDcrClients: 1`，且嚴格限制為 Google 官方的 redirect 網址格式），完成一次配對後再改回 `false`；已配對的 Client 仍可繼續正常使用。

## 安全設定檔與 `settings.json`

設定檔位於 `~/.gemini-local-mcp/settings.json`（Windows 由 NTFS ACL 保護，macOS 與 Linux 權限設為 `0700`）。

| 設定檔                | 開放工具                                                                                   | 路徑範圍                                                  | Shell（`run_shell`）                         |
| :-------------------- | :----------------------------------------------------------------------------------------- | :-------------------------------------------------------- | :------------------------------------------- |
| `readonly`            | `list_files`、`read_file`、`search_files`                                                  | 僅限 `allowedRoots`                                       | 停用                                         |
| `workspace`（_預設_） | 以上工具 + `edit_file`、`write_file`、`run_task`（若 `shell.enabled: true` 則含 `run_shell`） | 僅限 `allowedRoots`                                       | 預設停用；啟用時採白名單且禁用特殊字元       |
| `power`               | 全部工具（當 `shell.enabled: true`）                                                       | 若有設定則限於 `allowedRoots`；否則為本機扣除寫死封鎖項目 | 啟用；寫死防護與 `permissions.deny` 永遠生效 |

### CLI 指令參考

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

## 常駐背景服務（選用）

建議優先使用 `scripts/session.ps1` 或 `scripts/session.sh`，只在實際使用 Gemini 時才對外開放電腦。若需要常駐背景服務，可安裝以下設定：

- **Windows（工作排程器）：**
  ```powershell
  pwsh -File .\scripts\install-task.ps1
  # 移除：
  pwsh -File .\scripts\uninstall-task.ps1
  ```
- **Linux（`systemd --user`）：**
  ```bash
  ./scripts/install-systemd.sh
  # 移除：
  ./scripts/uninstall-systemd.sh
  ```
- **macOS（`launchd`）：**
  ```bash
  ./scripts/install-launchd.sh
  # 移除：
  ./scripts/uninstall-launchd.sh
  ```

## 緊急處置 / 一鍵斷開

```bash
# 1. 立即關閉對外網路連線
tailscale funnel --https=443 off

# 2. 撤銷所有 token 並輪換 Client Secret、Owner Code 與 Cookie 金鑰
#    （執行中的伺服器會自動重新載入 store.json 與 secrets.json）
node dist/cli.js rotate-secrets
```

完整的威脅模型與安全控制細節請參閱 [SECURITY.md](SECURITY.md)。
