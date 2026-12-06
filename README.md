# gemini-local-mcp

**繁體中文 (台灣) | [English](README.en.md)**

讓 **Google Gemini（網頁版／桌面版自訂應用程式）** 透過 **Tailscale Funnel** 安全連上你家電腦（支援 **Windows、macOS、Linux**）的本機 MCP 伺服器。內建 **OAuth 2.1 + PKCE**，只要跑一個程式就能搞定，不用煩瑣設定，也不會把電腦門戶大開。

## 為什麼做這個專案？

網路上常見的做法通常不是太危險，就是太麻煩：

- **門戶大開型**：在 `127.0.0.1:8010` 開一個沒加密驗證的 `supergateway`、放著動態註冊（DCR）人人都能連、每次開機都用 `npx -y` 現場抓未鎖定版本的套件、token 明文存在硬碟，還把 Desktop Commander（連改自己設定的工具都有）整個開出去。
- **過度隔離型**：一定要開 WSL2 + Docker 容器才能跑，結果 Windows 原生 PowerShell、macOS／Linux 本機工具、平常在寫的 Git 專案全都碰不到，用起來卡手卡腳。

`gemini-local-mcp` 走的是好上手又顧及安全的務實路線：**單一 Node.js 程式、只依賴 2 個鎖定版本的套件（`@modelcontextprotocol/sdk` + `zod`）、預設把危險權限關緊緊，2 分鐘就能在本機跑起來。**

## 主要亮點

- **單一程式搞定，不用 `supergateway` 也不用 `npx -y`**：把 OAuth 2.1 驗證跟無狀態 Streamable HTTP MCP 伺服器合在一起，只綁定本機 `127.0.0.1:8020`，伺服器重開也不會害 Gemini 斷線重連。
- **Windows / macOS / Linux 全支援**：內建 PowerShell（`scripts/*.ps1`）和 Bash（`scripts/*.sh`）一鍵啟動與安全檢查腳本，想開機常駐也有工作排程器、`systemd`、`launchd` 安裝腳本直接套用。
- **三種安全模式（在 `settings.json` 切換）**：
  - `readonly`：只能看檔案跟搜尋（`list_files`、`read_file`、`search_files`），而且限制在指定資料夾（`allowedRoots`）裡。
  - `workspace`（_預設推薦_）：多了編輯、寫檔（`edit_file`、`write_file`）和事先定義好的固定指令（`run_task`）。`run_shell` 預設關閉，開起來也會擋掉各種串接與跳脫符號。
  - `power`：跟 Claude Code 的 `bypassPermissions` 手感一樣，平常順順自動跑，但 `permissions.deny` 黑名單永遠優先攔截，底層安全鎖也關不掉。
- **改不掉的底層安全鎖**：
  - 伺服器自己的設定與金鑰資料夾（`~/.gemini-local-mcp`）和程式目錄（`dist/cli.js`、`scripts/`）寫死禁止存取，不管哪個模式、哪個工具都碰不到。
  - 路徑檢查會追到底層真實路徑（擋掉 symlink／Windows junction 偷跑出去），封鎖 `.git/` 修改、各種 Windows 怪路徑（混合斜線 UNC、ADS、尾端句點與空白、保留裝置名稱），也會直接擋下 `.env`、`*.pem`、`*.key`、`.ssh/`、`.aws/`、`credentials.json`、瀏覽器密碼檔等敏感檔案。
  - 預設的 `git` 任務強制關掉 `fsmonitor` 和 hooks；跑外部指令時會先清掉環境變數裡的各類 API Key／Secret／Token，逾時還會把整棵子程式一起收掉。
  - 刻意不提供 `set_config_value` 或任何讓 AI 偷改設定的工具。
- **實測相容 Gemini 的 OAuth 2.1**：
  - 預設用事先建好的固定 Client（`/oauth/register` 直接回 `404`）。如果你的 Gemini 介面需要動態註冊，也可以暫時把 `oauth.allowDcr` 打開（限額 1 組且只認 Google 官方回呼網址），配對完關掉後，原本配好的連線還是能正常續用。
  - 完整支援 Gemini 動態產生的 callback URL（`https://oauth-redirect.googleusercontent.com/r/*`、`https://gemini.google.com/*`），也同時在 `/.well-known/oauth-protected-resource` 和 `/.well-known/oauth-protected-resource/mcp` 回傳中繼資訊。
  - 全程強制 PKCE `S256`、`state`、RFC 9207 `iss`、RFC 8707 `resource`、`mcp:read`／`mcp:write` 權限分離、單次授權碼、防 CSRF 核准頁面、`owner_code` 猜錯鎖定，還支援信任主機的單鍵再次核准 Cookie。
  - 硬碟上不留任何明文密碼或 token（全部存 SHA-256 雜湊），跑 `revoke-all` 或 `rotate-secrets` 時，執行中的伺服器會自動即時生效；Refresh Token 輪換同時兼顧網路短暫重試與盜用偵測（偵測到重放直接整組撤銷）。
- **用完即關的 Tailscale Funnel 啟動器（`scripts/session.ps1` / `scripts/session.sh`）**：幫你開伺服器順便開啟 `tailscale funnel --bg <port>`，工作結束按一下 `Ctrl+C`，就會自動執行 `tailscale funnel --https=443 off` 把對外連線關掉，不怕忘記關門。

## 快速上手

先確認電腦已經裝好 **Node.js 22.12+**、**pnpm**，而且 **Tailscale** 已經登入。

### Windows（PowerShell）

```powershell
# 1. 安裝鎖定版本的套件並建置
pnpm install
pnpm build

# 2. 產生設定檔與登入資訊（會自動抓你這台電腦的 Tailscale *.ts.net 網址）
node dist/cli.js init --root "C:\Users\<you>\Documents\Github" --profile workspace

# 3. 跑一下健康檢查，確認設定沒問題
node dist/cli.js doctor

# 4. 隨開隨用啟動（按 Ctrl+C 會自動把 Tailscale Funnel 關掉）
pwsh -File .\scripts\session.ps1
```

想順便測試一下安全防護有沒有正常運作，開另一個視窗跑這行就好（Windows PowerShell 5.1 和 PowerShell 7 都能跑）：

```powershell
pwsh -File .\scripts\verify-security.ps1
```

### macOS / Linux（Bash）

```bash
# 1. 安裝鎖定版本的套件並建置
pnpm install
pnpm build

# 2. 產生設定檔與登入資訊（會自動抓你這台電腦的 Tailscale *.ts.net 網址）
node dist/cli.js init --root "$HOME/projects" --profile workspace

# 3. 跑一下健康檢查，確認設定沒問題
node dist/cli.js doctor

# 4. 隨開隨用啟動（按 Ctrl+C 會自動把 Tailscale Funnel 關掉）
./scripts/session.sh
```

開另一個終端機跑安全測試：

```bash
./scripts/verify-security.sh
```

### 在 Gemini（網頁版／桌面版）裡設定連線

1. 打開 **Gemini** → **設定** → **應用程式連結（Connected Apps）** → **自訂應用程式（Custom Apps）** → **建立自訂應用程式**。
2. 在 **MCP 伺服器網址** 貼上：`https://<machine>.<tailnet>.ts.net/mcp`。
3. 點開 **進階設定（Additional settings）**，把剛剛 `init` 印出來的 **Client ID** 和 **Client Secret** 貼進去。
4. 跳到授權核准頁面時，輸入你的 **Owner Code** 按核准。
5. 幫這個 App 取個名字存起來，開新對話打 `@<應用程式名稱>` 就能叫 Gemini 幫你操作本機檔案了。

> **小提醒（如果畫面找不到 Client ID 欄位）：** 如果你那邊的 Gemini 介面沒有提供手動輸入 Client ID／Client Secret，可以先把 `~/.gemini-local-mcp/settings.json` 裡的 `"allowDcr"` 改成 `true`（預設上限 1 組，而且只接受 Google 官方回呼網址），等配對成功後再改回 `false`，原本連好的 Gemini 還是會繼續正常運作。

## 三種安全模式與 `settings.json`

設定檔放在 `~/.gemini-local-mcp/settings.json`（Windows 會自動鎖成只有你本人跟 SYSTEM 能讀寫，macOS／Linux 則是 `0700`）。

| 模式                  | 會開放哪些工具                                                                              | 可存取範圍                                                 | Shell（`run_shell`）                           |
| :-------------------- | :------------------------------------------------------------------------------------------ | :--------------------------------------------------------- | :--------------------------------------------- |
| `readonly`            | `list_files`、`read_file`、`search_files`                                                   | 限 `allowedRoots` 內                                       | 關閉                                           |
| `workspace`（_預設_） | 上面那些 + `edit_file`、`write_file`、`run_task`（開了 `shell.enabled` 才會有 `run_shell`） | 限 `allowedRoots` 內                                       | 預設關閉；開啟時只放白名單且禁用串接符號       |
| `power`               | 全部工具（當 `shell.enabled: true`）                                                        | 有設 `allowedRoots` 就照範圍走；沒設則為本機扣除硬式黑名單 | 開啟，但底層保護跟 `permissions.deny` 一樣照攔 |

### 常用 CLI 指令

```bash
node dist/cli.js init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash|custom] [--force]
node dist/cli.js start [--data-dir <dir>]
node dist/cli.js doctor [--data-dir <dir>]
node dist/cli.js revoke-all [--data-dir <dir>]
node dist/cli.js rotate-secrets [--data-dir <dir>]
```

## 想開機常駐在背景？（選用）

平常還是最推薦用 `scripts/session.ps1` 或 `scripts/session.sh`，要用的時候再開最安心。如果真的需要一直掛在背景：

- **Windows（工作排程器）：**
  ```powershell
  pwsh -File .\scripts\install-task.ps1
  # 想移除：
  pwsh -File .\scripts\uninstall-task.ps1
  ```
- **Linux（`systemd --user`）：**
  ```bash
  ./scripts/install-systemd.sh
  # 想移除：
  ./scripts/uninstall-systemd.sh
  ```
- **macOS（`launchd`）：**
  ```bash
  ./scripts/install-launchd.sh
  # 想移除：
  ./scripts/uninstall-launchd.sh
  ```

## 發現怪怪的？緊急斷開與重設金鑰

```bash
# 1. 第一時間關掉對外公開
tailscale funnel --https=443 off

# 2. 一次作廢全部舊 token，順便換掉 Client Secret、Owner Code 和 Cookie 金鑰
#    （執行中的伺服器會自動讀到新檔案，不用手動重開也會立刻生效）
node dist/cli.js rotate-secrets
```

想看完整的威脅模型跟每一層安全設計細節，可以直接翻 [SECURITY.md](SECURITY.md)。
