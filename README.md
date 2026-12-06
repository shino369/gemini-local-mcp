# gemini-local-mcp

**繁體中文 (台灣) | [English](README.en.md)**

專為 **Google Gemini（Web / 桌面版自訂應用程式）** 設計的**單一處理程序、安全強化本機 MCP 伺服器**，內建 **OAuth 2.1 + PKCE**，透過 **Tailscale Funnel** 安全連線至你的本機電腦（支援 **Windows、macOS 與 Linux**）。

## 為什麼需要這個專案

現有的做法通常落在兩個極端：

- **主機暴露風險過高**：例如在 `127.0.0.1:8010` 開啟無驗證的 `supergateway`、常時開放動態用戶端註冊（DCR）、每次啟動都透過 `npx -y` 下載未鎖定版本的套件、以明文儲存權杖，以及將包含 `set_config_value` 在內的 Desktop Commander 權限全數開放。
- **日常使用過度複雜**：例如強制依賴 WSL2 + Docker 容器隔離，導致無法直接使用原生 PowerShell、macOS/Linux 本機工具與本機 Git 專案庫。

`gemini-local-mcp` 取兩者平衡：**單一 Node.js 處理程序、僅 2 個版本鎖定的執行期相依套件（`@modelcontextprotocol/sdk` + `zod`）、預設採 fail-closed 安全邊界，2 分鐘內即可完成跨平台部署。**

## 核心特色

- **單一處理程序，無須 `supergateway` 與 `npx -y`**：將 OAuth 2.1 閘道與無狀態 Streamable HTTP MCP 伺服器整合於單一處理程序，嚴格僅綁定於 `127.0.0.1:8020`。
- **跨平台支援（Windows / macOS / Linux）**：提供 PowerShell（`scripts/*.ps1`）與 Bash（`scripts/*.sh`）專用啟動腳本與安全性驗證腳本，並附帶可選的 Windows 工作排程器、Linux `systemd` 與 macOS `launchd` 常駐安裝腳本。
- **三種安全設定檔（`settings.json`）**：
  - `readonly`：僅於 `allowedRoots` 範圍內開放 `list_files`、`read_file` 與 `search_files`。
  - `workspace`（_預設_）：於 `allowedRoots` 內新增 `edit_file`、`write_file` 與預先核准的 `run_task` 任務。`run_shell` 預設停用，即使啟用亦會封鎖 shell 中繼字元。
  - `power`：類似 Claude Code 的 `bypassPermissions` 工作流程，`permissions.deny` 永遠優先判定，並保留不可覆寫的硬式防護。
- **不可覆寫的縱深防禦**：
  - 伺服器設定／金鑰／狀態目錄（`~/.gemini-local-mcp`）與安裝目錄（`dist/cli.js`、`scripts/`）於所有工具與設定檔中一律強制禁止存取。
  - 具備符號連結／目錄交接點解析能力（`realpath` 並向上追蹤尚未建立的新檔案父目錄）、禁止修改 `.git/`、封鎖混合斜線 UNC／ADS／Windows 尾端句點與空白／保留裝置名稱，並內建敏感檔案與目錄黑名單（`.env`、`*.pem`、`*.key`、`.ssh/`、`.aws/`、`credentials.json`、`secrets.json`、`store.json`、瀏覽器憑證檔）。
  - 預設 `git` 任務強制加上 `-c core.fsmonitor=false -c core.hooksPath=/dev/null`、淨化子處理程序環境變數（移除 `*SECRET*`、`*TOKEN*`、`*KEY*`、`MCP_*` 與雲端憑證）、逾時自動終止整棵處理程序樹。
  - 不提供 `set_config_value` 或任何可由 AI 自我修改設定的工具。
- **完整相容 Gemini 的 OAuth 2.1**：
  - 預設採用預先註冊的固定用戶端（`POST /oauth/register` 回傳 `404`；若需要可透過 `oauth.allowDcr: true` 暫時開啟受限 DCR，且配對完成後切回 `allowDcr: false` 仍可繼續正常更新權杖）。
  - 支援 Gemini 動態回呼網址（`https://oauth-redirect.googleusercontent.com/r/*`、`https://gemini.google.com/*`）並嚴格驗證路徑格式，亦支援以完全比對清單鎖定單一 URI。
  - 同時於 `/.well-known/oauth-protected-resource` 與 `/.well-known/oauth-protected-resource/mcp` 提供 RFC 9728 中繼資料。
  - 強制要求 PKCE `S256`、`state`、RFC 9207 `iss`、RFC 8707 `resource` 驗證、權限範圍強制檢查（`mcp:read` 與 `mcp:write`）、單次使用授權碼、綁定 Cookie 的 CSRF 核准頁面、`owner_code` 暴力破解速率限制，以及僅限信任主機的單鍵再次核准 Cookie。
  - 磁碟上僅儲存 SHA-256 雜湊值（零明文權杖與密鑰）、執行 `revoke-all`／`rotate-secrets` 時執行中的伺服器自動即時重載、支援 RFC 7009 `/oauth/revoke`，以及具備子權杖作廢寬限期與重放全系列撤銷機制的 Refresh Token Rotation。
- **隨用隨開的 Tailscale Funnel 啟動器（`scripts/session.ps1` / `scripts/session.sh`）**：自動啟動伺服器並開啟 `tailscale funnel --bg <port>`，按下 `Ctrl+C` 結束工作時自動執行 `tailscale funnel --https=443 off` 關閉對外公開。

## 快速開始

前置需求：**Node.js 22.12+**、**pnpm**，以及已登入的 **Tailscale**。

### Windows（PowerShell）

```powershell
# 1. 安裝鎖定版本相依套件並建置
pnpm install
pnpm build

# 2. 初始化設定與認證資訊（自動偵測你的 Tailscale *.ts.net 主機名稱）
node dist/cli.js init --root "C:\Users\<you>\Documents\Github" --profile workspace

# 3. 檢查設定與安全性狀態
node dist/cli.js doctor

# 4. 啟動隨用隨開工作階段（按 Ctrl+C 自動關閉 Tailscale Funnel）
pwsh -File .\scripts\session.ps1
```

在另一個終端機視窗執行即時安全性冒煙驗證（相容 Windows PowerShell 5.1 與 PowerShell 7）：

```powershell
pwsh -File .\scripts\verify-security.ps1
```

### macOS / Linux（Bash）

```bash
# 1. 安裝鎖定版本相依套件並建置
pnpm install
pnpm build

# 2. 初始化設定與認證資訊（自動偵測你的 Tailscale *.ts.net 主機名稱）
node dist/cli.js init --root "$HOME/projects" --profile workspace

# 3. 檢查設定與安全性狀態
node dist/cli.js doctor

# 4. 啟動隨用隨開工作階段（按 Ctrl+C 自動關閉 Tailscale Funnel）
./scripts/session.sh
```

在另一個終端機視窗執行即時安全性冒煙驗證：

```bash
./scripts/verify-security.sh
```

### 在 Gemini（Web / 桌面版）中連線

1. 開啟 **Gemini** → **設定** → **應用程式連結（Connected Apps）** → **自訂應用程式（Custom Apps）** → **建立自訂應用程式**。
2. 輸入 **MCP 伺服器網址**：`https://<machine>.<tailnet>.ts.net/mcp`。
3. 展開 **進階設定（Additional settings）**，貼上 `init` 輸出的 **Client ID** 與 **Client Secret**。
4. 進入核准頁面後輸入 **Owner Code** 完成授權。
5. 儲存應用程式，於新的 Gemini 對話中輸入 `@<應用程式名稱>` 即可開始呼叫本機工具。

> **提示（DCR 備援方式）：** 若你的 Gemini 介面未顯示手動輸入 Client ID／Client Secret 的欄位，可暫時將 `~/.gemini-local-mcp/settings.json` 中的 `"allowDcr"` 改為 `true`（上限為 `maxDcrClients: 1`，且嚴格限制僅允許 Google 官方回呼網址），完成首次配對後再改回 `false`；已完成配對的用戶端仍會持續正常運作。

## 安全設定檔與 `settings.json`

設定檔位於 `~/.gemini-local-mcp/settings.json`（Windows 上套用使用者專屬 NTFS ACL，macOS 與 Linux 上套用 `0700` 權限）。

| 設定檔                | 開放工具                                                                                        | 路徑範圍                                                     | Shell（`run_shell`）                         |
| :-------------------- | :---------------------------------------------------------------------------------------------- | :----------------------------------------------------------- | :------------------------------------------- |
| `readonly`            | `list_files`、`read_file`、`search_files`                                                       | 僅限 `allowedRoots`                                          | 停用                                         |
| `workspace`（_預設_） | 上述工具 + `edit_file`、`write_file`、`run_task`（若 `shell.enabled: true` 則另含 `run_shell`） | 僅限 `allowedRoots`                                          | 預設停用；啟用時採無中繼字元之白名單制       |
| `power`               | 全部工具（當 `shell.enabled: true`）                                                            | 若有設定 `allowedRoots` 則受其限制；否則為本機減去硬式封鎖區 | 啟用，硬式防護與 `permissions.deny` 永遠生效 |

### CLI 指令參考

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

## 背景常駐服務（選用）

建議優先使用 `scripts/session.ps1` 或 `scripts/session.sh`，僅在實際操作 Gemini 時才對外開啟連線。若確實需要開機自動常駐執行：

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

## 資安事件應變／緊急斷開

```bash
# 1. 立即關閉對外網路公開
tailscale funnel --https=443 off

# 2. 撤銷所有權杖並重新產生 Client Secret、Owner Code 與 Cookie 金鑰
#    （執行中的伺服器會自動偵測並重載 store.json 與 secrets.json）
node dist/cli.js rotate-secrets
```

完整的威脅模型與安全防禦細節請參閱 [SECURITY.md](SECURITY.md)。
