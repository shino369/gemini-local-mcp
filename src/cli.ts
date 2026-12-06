#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createDefaultSettings,
  getDefaultDataDir,
  isLoopbackHost,
  loadRuntimeConfig,
  type SecretsConfig,
  type SecurityProfile,
  type ShellKind,
} from "./config.js";
import { randomToken, sha256Hex } from "./oauth/crypto.js";
import { OAuthTokenStore } from "./oauth/store.js";
import { isPathInsideDir } from "./security/pathGuard.js";
import { startGeminiLocalMcpServer } from "./server.js";

const KNOWN_FLAGS = new Set([
  "host",
  "root",
  "profile",
  "port",
  "shell",
  "data-dir",
  "force",
  "help",
]);

export function parseCliArgs(argv: string[]): {
  command: string;
  flags: Record<string, string | boolean>;
} {
  const [command = "help", ...rest] = argv;
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith("--")) {
      throw new Error(`Unexpected positional argument: "${arg}".`);
    }
    const body = arg.slice(2);
    const eqIdx = body.indexOf("=");
    if (eqIdx >= 0) {
      const key = body.slice(0, eqIdx);
      const val = body.slice(eqIdx + 1);
      if (!KNOWN_FLAGS.has(key)) {
        throw new Error(`Unknown flag: --${key}`);
      }
      flags[key] = val;
    } else {
      const key = body;
      if (!KNOWN_FLAGS.has(key)) {
        throw new Error(`Unknown flag: --${key}`);
      }
      const next = rest[i + 1];
      if (
        key !== "force" &&
        key !== "help" &&
        next !== undefined &&
        !next.startsWith("--")
      ) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    }
  }
  return { command, flags };
}

function getServerPackageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
}

function detectTailscaleHost(): string | null {
  const candidates =
    process.platform === "darwin"
      ? ["tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
      : ["tailscale"];
  for (const bin of candidates) {
    try {
      const raw = execFileSync(bin, ["status", "--self", "--json"], {
        encoding: "utf8",
        timeout: 5000,
        stdio: ["ignore", "pipe", "ignore"],
      });
      const parsed = JSON.parse(raw) as { Self?: { DNSName?: string } };
      const dns = parsed.Self?.DNSName?.trim().replace(/\.$/, "");
      if (dns) return dns;
    } catch {
      // Try next candidate.
    }
  }
  return null;
}

function getWindowsCurrentUserSid(): string | null {
  try {
    const out = execFileSync("whoami", ["/user", "/fo", "csv", "/nh"], {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const match = out.match(/S-1-[0-9-]+/);
    return match ? match[0] : null;
  } catch {
    return null;
  }
}

function tightenDirectoryAcl(dirPath: string): boolean {
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(dirPath, 0o700);
      return true;
    } catch {
      console.warn(
        `Warning: failed to chmod 0700 on ${dirPath}. Restrict permissions manually.`,
      );
      return false;
    }
  }
  const sid = getWindowsCurrentUserSid();
  if (!sid) {
    console.warn(
      `Warning: could not determine Windows user SID to tighten ACL on ${dirPath}.`,
    );
    return false;
  }
  try {
    execFileSync(
      "icacls",
      [
        dirPath,
        "/inheritance:r",
        "/grant:r",
        `*${sid}:(OI)(CI)F`,
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
      ],
      {
        stdio: "ignore",
        timeout: 5000,
      },
    );
    return true;
  } catch {
    console.warn(
      `Warning: icacls failed on ${dirPath}. Verify NTFS permissions manually.`,
    );
    return false;
  }
}

function writeRestrictedJson(filePath: string, data: unknown): void {
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const fd = fs.openSync(
    tmp,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC,
    0o600,
  );
  try {
    fs.writeSync(fd, payload, null, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Windows relies on parent folder NTFS ACL.
  }
}

function generateSecrets(): {
  config: SecretsConfig;
  plainClientSecret: string;
  plainOwnerCode: string;
} {
  const clientId = randomToken("gemini_mcp", 12);
  const plainClientSecret = randomToken("sec", 32);
  const plainOwnerCode = randomToken("own", 18);
  const cookieSecret = randomToken("ck", 32);

  return {
    config: {
      clientId,
      clientSecretHash: sha256Hex(plainClientSecret),
      ownerCodeHash: sha256Hex(plainOwnerCode),
      cookieSecret,
      createdAt: new Date().toISOString(),
    },
    plainClientSecret,
    plainOwnerCode,
  };
}

function printCredentialsBox(params: {
  publicHost: string;
  clientId: string;
  clientSecret: string;
  ownerCode: string;
  dataDir: string;
  profile: SecurityProfile;
}): void {
  console.log("");
  console.log(
    "==================================================================",
  );
  console.log(" Gemini Custom App Connection Details (SAVE THESE NOW!)");
  console.log(
    " Plaintext secrets are NOT stored on disk (SHA-256 hashes only).",
  );
  console.log(
    "==================================================================",
  );
  console.log(`  MCP Server URL : https://${params.publicHost}/mcp`);
  console.log(`  Client ID      : ${params.clientId}`);
  console.log(`  Client Secret  : ${params.clientSecret}`);
  console.log(`  Owner Code     : ${params.ownerCode}`);
  console.log(`  Profile        : ${params.profile}`);
  console.log(`  Config Dir     : ${params.dataDir}`);
  console.log(
    "==================================================================",
  );
  const sessionCmd =
    process.platform === "win32"
      ? "pwsh -File .\\scripts\\session.ps1"
      : "./scripts/session.sh";
  console.log("Next steps:");
  console.log("  1. Review settings.json in the config directory.");
  console.log(
    "  2. Start an on-demand session (auto-closes Funnel on Ctrl+C):",
  );
  console.log(`       ${sessionCmd}`);
  console.log("  3. In Gemini -> Settings -> Connected Apps -> Custom Apps:");
  console.log("     Paste the MCP Server URL, open Additional Settings,");
  console.log(
    "     enter Client ID & Client Secret, and approve with Owner Code.",
  );
  console.log("");
}

function cmdInit(flags: Record<string, string | boolean>): void {
  const dataDir =
    typeof flags["data-dir"] === "string"
      ? path.resolve(flags["data-dir"])
      : getDefaultDataDir();
  const force = Boolean(flags.force);

  const settingsPath = path.join(dataDir, "settings.json");
  const secretsPath = path.join(dataDir, "secrets.json");
  if ((fs.existsSync(settingsPath) || fs.existsSync(secretsPath)) && !force) {
    console.error(
      `Config already exists in ${dataDir}. Pass --force to overwrite (or use rotate-secrets).`,
    );
    process.exit(1);
  }

  let publicHost = typeof flags.host === "string" ? flags.host.trim() : "";
  if (!publicHost) {
    const detected = detectTailscaleHost();
    if (detected) {
      publicHost = detected;
      console.log(`Auto-detected Tailscale MagicDNS host: ${publicHost}`);
    } else {
      console.error(
        "Could not auto-detect Tailscale DNSName. Specify --host <machine>.<tailnet>.ts.net",
      );
      process.exit(1);
    }
  }

  const profile = (
    typeof flags.profile === "string" ? flags.profile : "workspace"
  ) as SecurityProfile;
  if (!["readonly", "workspace", "power"].includes(profile)) {
    console.error(
      `Invalid --profile "${profile}". Choose readonly | workspace | power.`,
    );
    process.exit(1);
  }

  const shellKind = (
    typeof flags.shell === "string"
      ? flags.shell
      : process.platform === "win32"
        ? "pwsh"
        : "custom"
  ) as ShellKind;

  const port = typeof flags.port === "string" ? Number(flags.port) : 8020;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(
      `Invalid --port "${String(flags.port)}". Expected integer 1..65535.`,
    );
    process.exit(1);
  }

  const rootArg = typeof flags.root === "string" ? flags.root : process.cwd();
  const allowedRoots = rootArg
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((r) => path.resolve(r));

  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  // Tighten ACL before writing secret files so there is no exposure window.
  tightenDirectoryAcl(dataDir);

  const settings = createDefaultSettings({
    publicHost,
    allowedRoots,
    profile,
    listenPort: port,
    shellKind,
  });
  const {
    config: secrets,
    plainClientSecret,
    plainOwnerCode,
  } = generateSecrets();

  writeRestrictedJson(settingsPath, settings);
  writeRestrictedJson(secretsPath, secrets);
  const storePath = path.join(dataDir, "store.json");
  if (force && fs.existsSync(storePath)) {
    new OAuthTokenStore(storePath).revokeAll();
  }

  printCredentialsBox({
    publicHost: settings.publicHost,
    clientId: secrets.clientId,
    clientSecret: plainClientSecret,
    ownerCode: plainOwnerCode,
    dataDir,
    profile: settings.profile,
  });
}

async function cmdStart(
  flags: Record<string, string | boolean>,
): Promise<void> {
  const dataDir =
    typeof flags["data-dir"] === "string"
      ? path.resolve(flags["data-dir"])
      : getDefaultDataDir();
  const cfg = loadRuntimeConfig(dataDir);
  const serverRoot = getServerPackageRoot();
  // Always protect the server's own install directory (dist/cli.js, scripts/*.ps1) against self-overwrite.
  const running = await startGeminiLocalMcpServer(cfg, [serverRoot]);

  console.log(
    `[gemini-local-mcp] listening on http://${running.host}:${running.port} ` +
      `(public: https://${cfg.settings.publicHost}/mcp, profile: ${cfg.settings.profile}, dcr: ${cfg.settings.oauth.allowDcr})`,
  );

  let closing = false;
  const shutdown = async (signal: string) => {
    if (closing) return;
    closing = true;
    console.log(`\n[gemini-local-mcp] received ${signal}, shutting down...`);
    await running.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

function cmdRotateSecrets(flags: Record<string, string | boolean>): void {
  const dataDir =
    typeof flags["data-dir"] === "string"
      ? path.resolve(flags["data-dir"])
      : getDefaultDataDir();
  const cfg = loadRuntimeConfig(dataDir);
  const store = new OAuthTokenStore(cfg.storePath);
  store.revokeAll();

  const {
    config: secrets,
    plainClientSecret,
    plainOwnerCode,
  } = generateSecrets();
  writeRestrictedJson(cfg.secretsPath, secrets);

  console.log(
    "All existing tokens revoked and new OAuth credentials generated.",
  );
  console.log(
    "Running servers detect the updated files automatically on the next request.",
  );
  printCredentialsBox({
    publicHost: cfg.settings.publicHost,
    clientId: secrets.clientId,
    clientSecret: plainClientSecret,
    ownerCode: plainOwnerCode,
    dataDir,
    profile: cfg.settings.profile,
  });
}

function cmdRevokeAll(flags: Record<string, string | boolean>): void {
  const dataDir =
    typeof flags["data-dir"] === "string"
      ? path.resolve(flags["data-dir"])
      : getDefaultDataDir();
  const cfg = loadRuntimeConfig(dataDir);
  const store = new OAuthTokenStore(cfg.storePath);
  store.revokeAll();
  console.log(
    `Revoked all issued tokens and authorization codes in ${cfg.storePath}.`,
  );
  console.log(
    "Running servers reload store.json automatically on the next request.",
  );
}

function cmdDoctor(flags: Record<string, string | boolean>): void {
  const dataDir =
    typeof flags["data-dir"] === "string"
      ? path.resolve(flags["data-dir"])
      : getDefaultDataDir();
  const serverRoot = getServerPackageRoot();
  let ok = true;
  const check = (label: string, pass: boolean, detail: string) => {
    const icon = pass ? "[OK]" : "[FAIL]";
    console.log(`${icon} ${label}: ${detail}`);
    if (!pass) ok = false;
  };

  try {
    const cfg = loadRuntimeConfig(dataDir);
    check(
      "Config & Secrets",
      true,
      `Loaded from ${dataDir} (profile=${cfg.settings.profile})`,
    );
    check(
      "Loopback Bind",
      isLoopbackHost(cfg.settings.listenHost),
      `${cfg.settings.listenHost}:${cfg.settings.listenPort}`,
    );
    check(
      "DCR Disabled",
      !cfg.settings.oauth.allowDcr,
      `allowDcr=${cfg.settings.oauth.allowDcr}`,
    );
    check(
      "PKCE Required",
      cfg.settings.oauth.requirePkce,
      `requirePkce=${cfg.settings.oauth.requirePkce}`,
    );

    for (const root of cfg.settings.allowedRoots) {
      const exists = fs.existsSync(root);
      const overlapsDataDir = isPathInsideDir(cfg.dataDir, root);
      const overlapsServerRoot = isPathInsideDir(serverRoot, root);
      const detail = !exists
        ? "missing"
        : overlapsDataDir
          ? "WARNING: encloses dataDir (blocked at runtime)"
          : overlapsServerRoot
            ? "exists (note: server install dir is protected at runtime)"
            : "exists";
      check(`Allowed Root (${root})`, exists && !overlapsDataDir, detail);
    }

    if (fs.existsSync(cfg.storePath)) {
      const rawStore = fs.readFileSync(cfg.storePath, "utf8");
      const hasPlainToken = /mcp_(?:at|rt|code|sec)_/.test(rawStore);
      check(
        "Store Hashed",
        !hasPlainToken,
        hasPlainToken ? "Plaintext token detected!" : "No plaintext tokens",
      );
    } else {
      check("Store File", true, "Not yet created (no tokens issued yet)");
    }

    const tsHost = detectTailscaleHost();
    check(
      "Tailscale CLI",
      Boolean(tsHost),
      tsHost
        ? `Detected ${tsHost} (configured: ${cfg.settings.publicHost})`
        : "Not detected in PATH",
    );
  } catch (err) {
    check("Runtime Config", false, (err as Error).message);
  }

  if (!ok) {
    process.exit(1);
  }
}

function printHelp(): void {
  console.log(`gemini-local-mcp — Secure, single-process MCP server for Gemini Custom Apps

Usage:
  gemini-local-mcp init [--host <ts.net>] [--root <dir1,dir2>] [--profile workspace|readonly|power] [--port 8020] [--shell pwsh|powershell|git-bash] [--force]
  gemini-local-mcp start [--data-dir <dir>]
  gemini-local-mcp doctor [--data-dir <dir>]
  gemini-local-mcp revoke-all [--data-dir <dir>]
  gemini-local-mcp rotate-secrets [--data-dir <dir>]
`);
}

async function main(): Promise<void> {
  const { command, flags } = parseCliArgs(process.argv.slice(2));
  switch (command) {
    case "init":
      cmdInit(flags);
      break;
    case "start":
      await cmdStart(flags);
      break;
    case "doctor":
      cmdDoctor(flags);
      break;
    case "revoke-all":
      cmdRevokeAll(flags);
      break;
    case "rotate-secrets":
      cmdRotateSecrets(flags);
      break;
    default:
      printHelp();
      break;
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) ===
    path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main().catch((err: unknown) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
