# gemini-local-mcp

**中文 | [English](README.en.md)**

內建 **OAuth 2.1 + PKCE** 的本機 MCP 伺服器，讓你透過 **Tailscale Funnel** 從 **Google Gemini（網頁版 / 桌面版 Custom Apps）** 控制本機電腦（**Windows、macOS 或 Linux**）；當 **Antigravity** 額度用完時，依然可以繼續推進手邊任務。

## 功能特色

- **從 Gemini 操作本機電腦**：瀏覽與搜尋檔案（`list_files`、`read_file`、`search_files`）、編輯或新增程式碼與文件（`edit_file`、`write_file`）、執行預先核准的指令（`run_task`），並可選擇性開啟本機 shell 指令（`run_shell`）。
- **單一程序、輕量簡潔**：將 OAuth 2.1 驗證與無狀態的 Streamable HTTP MCP 伺服器整合在同一個 Node.js 程序中，僅相依兩個鎖定版本的執行期套件（`@modelcontextprotocol/sdk` 與 `zod`），不需要 `supergateway`、Python proxy 或 `npx -y`。
- **三種安全設定檔（`settings.json`）**：
  - `readonly`：僅在 `allowedRoots` 範圍內開放 `list_files`、`read_file` 與 `search_files`。
  - `workspace`（_預設_）：額外開放 `allowedRoots` 內的 `edit_file`、`write_file` 與預先核准的 `run_task` 指令；`run_shell` 預設維持關閉。
  - `power`：類似 Claude Code 的 `bypassPermissions` 工作流，但 `permissions.deny` 與寫死的底層防護依然生效。
- **跨平台腳本**：內建隨需啟動腳本（`scripts/session.ps1` / `scripts/session.sh`）、即時安全檢查腳本（`scripts/verify-security.ps1` / `scripts/verify-security.sh`），以及選用的背景服務安裝腳本（Windows 工作排程器、Linux `systemd`、macOS `launchd`）。
- **相容 Gemini 的 OAuth 2.1**：支援 Gemini 的動態 callback URL（`https://oauth-redirect.googleusercontent.com/r/*`、`https://gemini.google.com/*`），同時在 `/.well-known/oauth-protected-resource` 與 `/.well-known/oauth-protected-resource/mcp` 提供 RFC 9728 metadata，並強制執行 PKCE `S256`、RFC 9207 `iss`、RFC 8707 `resource` 及 RFC 7009 `/oauth/revoke`。

## 安全性考量

將本機操作權限開放給雲端 AI 主要面臨兩種風險：來自網際網路的未授權存取，以及通過驗證後的間接 prompt injection。`gemini-local-mcp` 預設針對兩者提供防護：

- **傳輸與 HTTP 邊界**：嚴格綁定 `127.0.0.1:8020`（若設定非本機回環位址則採 fail-closed 拒絕啟動），移除任何無驗證的本機橋接埠（如 `supergateway`），依嚴格白名單驗證 `Host` 與 `Origin`，且絕不回傳 `Access-Control-Allow-Origin: *`。
- **驗證與 token 管理**：預設停用動態用戶端註冊（`POST /oauth/register` 回傳 `404`），每次呼叫 `/mcp` 皆須攜帶有效的 OAuth Bearer token 並強制檢查 scope（`mcp:read` / `mcp:write`）。密鑰與 token 在磁碟上只保留 SHA-256 雜湊值，`owner_code` 授權確認具備 CSRF 防護與速率限制，且 Refresh Token 輪換在偵測到重放攻擊時會撤銷整個 token 家族。
- **無法覆寫的工具防護**：
  - 伺服器自身的設定與金鑰資料夾（`~/.gemini-local-mcp`）以及安裝目錄（`dist/cli.js`、`scripts/`）在所有工具與設定檔中一律寫死禁止存取。
  - 路徑解析會追蹤 symlink 與 junction（透過 `realpath`），封鎖對 `.git/` 的竄改與各種 Windows 路徑繞過手法（混合斜線 UNC、ADS、尾端句點或空白、保留裝置名稱），並攔截敏感檔案與資料夾（`.env`、`*.pem`、`*.key`、`.ssh/`、`.aws/`、`credentials.json`、`secrets.json`、`store.json` 與瀏覽器憑證檔案）。
  - 預設的 `git` 任務會停用 `core.fsmonitor` 與 hooks；子程序執行前會清除環境變數中的 `*SECRET*`、`*TOKEN*`、`*KEY*`、`MCP_*` 與雲端憑證，並於逾時時終止整棵子程序樹。不提供 `set_config_value` 或任何可修改自身設定的工具。
- **建議使用方式**：
  - 建議改用 `scripts/session.ps1` / `scripts/session.sh`，避免讓 Tailscale Funnel 24 小時常開；結束時按 `Ctrl+C` 會自動執行 `tailscale funnel --https=443 off`。
  - 日常使用請維持 `profile: "workspace"` 與 `shell.enabled: false`。啟用 `power` 模式或 `run_shell` 等同以嚴格隔離換取便利性，請避免在具備寫入或 shell 權限的同一個 Gemini 對話中瀏覽不受信任的外部網頁。
  - 若懷疑金鑰外洩，請立即執行 `tailscale funnel --https=443 off` 與 `node dist/cli.js rotate-secrets`（執行中的伺服器會自動重新載入撤銷或輪換後的檔案）。

完整的威脅模型請參閱 [SECURITY.md](SECURITY.md)。

## 使用方式

事前需求：**Node.js 22.12+**、**pnpm**，以及已登入的 **Tailscale**。

### 1. 安裝與初始化

**Windows（PowerShell）：**

```powershell
pnpm install
pnpm build
node dist/cli.js init --root "C:\Users\<you>\the-dir-you-want-gemini-to-access" --profile workspace
node dist/cli.js doctor
```

**macOS / Linux（Bash）：**

```bash
pnpm install
pnpm build
node dist/cli.js init --root "$HOME/the-dir-you-want-gemini-to-access" --profile workspace
node dist/cli.js doctor
```

`init` 會自動偵測你的 Tailscale `*.ts.net` 主機名稱，建立 `~/.gemini-local-mcp/settings.json` 與雜湊後的憑證檔（`secrets.json`）、鎖定資料夾權限（Windows 使用 NTFS ACL，macOS / Linux 設為 `0700`），並在終端機印出僅顯示一次的 **Client ID**、**Client Secret** 與 **Owner Code**。

### 2. 隨需啟動服務

**Windows：**

```powershell
pwsh -File .\scripts\session.ps1
```

**macOS / Linux：**

```bash
./scripts/session.sh
```

使用完畢後按 `Ctrl+C`，Tailscale Funnel 會自動關閉。

（_選用_）在另一個終端機驗證執行中的伺服器：

```powershell
# Windows (PowerShell 5.1 or 7)
pwsh -File .\scripts\verify-security.ps1
```

```bash
# macOS / Linux
./scripts/verify-security.sh
```

### 3. 從 Gemini（網頁版 / 桌面版）連線

1. 開啟 **Gemini** → **設定（Settings）** → **已連結的應用程式（Connected Apps）** → **自訂應用程式（Custom Apps）** → **建立自訂應用程式（Create custom app）**。
2. 將 **MCP Server URL** 設為 `https://<machine>.<tailnet>.ts.net/mcp`。
3. 展開 **其他設定（Additional settings）**，貼上步驟 1 產生的 **Client ID** 與 **Client Secret**。
4. 在授權確認頁面輸入 **Owner Code** 以核准連線。
5. 儲存應用程式後，在新的 Gemini 對話中輸入 `@<AppName>` 即可開始使用。

> **DCR 備用方案：** 如果你的 Gemini 介面未顯示手動輸入 Client ID / Client Secret 的欄位，可暫時將 `~/.gemini-local-mcp/settings.json` 中的 `"allowDcr"` 設為 `true`（`maxDcrClients: 1`，限 Google 官方的 redirect 網址格式），完成一次配對後再改回 `false`，已配對的 Client 仍會繼續正常運作。

### 4. 安全設定檔與 CLI 參考

| 設定檔                | 開放工具                                                                                   | 路徑範圍                                                  | Shell（`run_shell`）                         |
| :-------------------- | :----------------------------------------------------------------------------------------- | :-------------------------------------------------------- | :------------------------------------------- |
| `readonly`            | `list_files`、`read_file`、`search_files`                                                  | 僅限 `allowedRoots`                                       | 停用                                         |
| `workspace`（_預設_） | 以上工具 + `edit_file`、`write_file`、`run_task`（若 `shell.enabled: true` 則含 `run_shell`） | 僅限 `allowedRoots`                                       | 預設停用；啟用時採白名單且禁用特殊字元       |
| `power`               | 全部工具（當 `shell.enabled: true`）                                                       | 若有設定則限於 `allowedRoots`；否則為本機扣除寫死封鎖項目 | 啟用；寫死防護與 `permissions.deny` 依然生效 |

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

### 5. 常駐背景服務（選用）

如果不使用 `session.ps1` / `session.sh`，而需要常駐背景服務：

- **Windows（工作排程器）：** `pwsh -File .\scripts\install-task.ps1`（移除：`uninstall-task.ps1`）
- **Linux（`systemd --user`）：** `./scripts/install-systemd.sh`（移除：`uninstall-systemd.sh`）
- **macOS（`launchd`）：** `./scripts/install-launchd.sh`（移除：`uninstall-launchd.sh`）

### 緊急一鍵斷開

```bash
tailscale funnel --https=443 off
node dist/cli.js rotate-secrets
```
