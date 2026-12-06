import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { z } from "zod";

export const SecurityProfileSchema = z.enum(["readonly", "workspace", "power"]);
export type SecurityProfile = z.infer<typeof SecurityProfileSchema>;

export const ShellKindSchema = z.enum([
  "pwsh",
  "powershell",
  "git-bash",
  "custom",
]);
export type ShellKind = z.infer<typeof ShellKindSchema>;

export const TaskDefinitionSchema = z.object({
  command: z.string().min(1),
  args: z.array(z.string()).default([]),
  cwd: z.string().optional(),
  timeoutMs: z.number().int().min(1000).max(300_000).default(30_000),
  description: z.string().optional(),
});
export type TaskDefinition = z.infer<typeof TaskDefinitionSchema>;

export const SettingsSchema = z.object({
  publicHost: z
    .string()
    .min(1)
    .regex(/^[a-zA-Z0-9.-]+(?::\d+)?$/, "Invalid publicHost format"),
  listenHost: z.string().default("127.0.0.1"),
  listenPort: z.number().int().min(0).max(65535).default(8020),
  allowNonLoopback: z.boolean().default(false),
  profile: SecurityProfileSchema.default("workspace"),
  allowedRoots: z.array(z.string().min(1)).default([]),
  defaultCwd: z.string().min(1).optional(),
  shell: z
    .object({
      kind: ShellKindSchema.default("pwsh"),
      executable: z.string().optional(),
      enabled: z.boolean().default(false),
      timeoutMs: z.number().int().min(1000).max(300_000).default(60_000),
      maxOutputBytes: z
        .number()
        .int()
        .min(1024)
        .max(1024 * 1024)
        .default(131_072),
    })
    .default({}),
  limits: z
    .object({
      maxBodyBytes: z
        .number()
        .int()
        .min(4096)
        .max(10 * 1024 * 1024)
        .default(1024 * 1024),
      maxReadBytes: z
        .number()
        .int()
        .min(1024)
        .max(5 * 1024 * 1024)
        .default(512 * 1024),
      maxWriteBytes: z
        .number()
        .int()
        .min(1024)
        .max(5 * 1024 * 1024)
        .default(512 * 1024),
      maxSearchMatches: z.number().int().min(1).max(2000).default(200),
      maxListEntries: z.number().int().min(1).max(2000).default(300),
      requestTimeoutMs: z.number().int().min(1000).max(300_000).default(30_000),
    })
    .default({}),
  oauth: z
    .object({
      accessTokenTtlSec: z
        .number()
        .int()
        .min(300)
        .max(30 * 86400)
        .default(86_400),
      refreshTokenTtlSec: z
        .number()
        .int()
        .min(3600)
        .max(90 * 86400)
        .default(14 * 86400),
      refreshRotationGraceSec: z.number().int().min(0).max(300).default(30),
      authCodeTtlSec: z.number().int().min(60).max(900).default(300),
      ownerCookieTtlSec: z
        .number()
        .int()
        .min(300)
        .max(30 * 86400)
        .default(7 * 86400),
      requirePkce: z.boolean().default(true),
      allowDcr: z.boolean().default(false),
      maxDcrClients: z.number().int().min(1).max(50).default(1),
      allowedRedirectPatterns: z
        .array(z.string().min(1))
        .default([
          "https://oauth-redirect.googleusercontent.com/r/*",
          "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
          "https://oauth-redirect.googleusercontent.com/a/*",
          "https://gemini.google.com/*",
          "https://vertexaisearch.cloud.google.com/oauth-redirect",
        ]),
      exactRedirectUris: z.array(z.string().min(1)).default([]),
      trustedOneClickHosts: z
        .array(z.string().min(1))
        .default(["oauth-redirect.googleusercontent.com", "gemini.google.com"]),
      authFailWindowSec: z.number().int().min(30).max(3600).default(300),
      authFailMax: z.number().int().min(1).max(50).default(5),
      dcrWindowSec: z.number().int().min(60).max(86400).default(3600),
      dcrMaxPerWindow: z.number().int().min(1).max(100).default(5),
    })
    .default({}),
  permissions: z
    .object({
      allow: z
        .array(z.string())
        .default(["Read", "List", "Grep", "Edit", "Write", "RunTask"]),
      deny: z
        .array(z.string())
        .default([
          "Read(**/.env)",
          "Read(**/.env.*)",
          "Read(**/*.pem)",
          "Read(**/*.key)",
          "Read(**/.ssh/**)",
          "Read(**/.aws/**)",
          "Edit(**/settings.json)",
          "Write(**/settings.json)",
          "Shell(rm -rf /*)",
          "Shell(rm -rf ~*)",
          "Shell(format *)",
          "Shell(diskpart *)",
          "Shell(reg *)",
          "Shell(shutdown *)",
          "Shell(powershell*-enc*)",
          "Shell(pwsh*-enc*)",
          "Shell(curl *|*sh*)",
          "Shell(iwr *|*iex*)",
        ]),
    })
    .default({}),
  tasks: z
    .record(z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/), TaskDefinitionSchema)
    .default({
      "git-status": {
        command: "git",
        args: [
          "-c",
          "core.fsmonitor=false",
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "diff.external=",
          "status",
          "--short",
          "--branch",
        ],
        timeoutMs: 15_000,
        description: "Show concise git working tree status",
      },
      "git-diff-stat": {
        command: "git",
        args: [
          "-c",
          "core.fsmonitor=false",
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "diff.external=",
          "diff",
          "--no-ext-diff",
          "--no-textconv",
          "--stat",
        ],
        timeoutMs: 15_000,
        description: "Show git diff summary",
      },
    }),
});

export type Settings = z.infer<typeof SettingsSchema>;

export const SecretsSchema = z.object({
  clientId: z.string().min(8),
  clientSecretHash: z.string().regex(/^[0-9a-f]{64}$/),
  ownerCodeHash: z.string().regex(/^[0-9a-f]{64}$/),
  cookieSecret: z.string().min(32),
  createdAt: z.string(),
});
export type SecretsConfig = z.infer<typeof SecretsSchema>;

export interface LoadedRuntimeConfig {
  dataDir: string;
  settingsPath: string;
  secretsPath: string;
  storePath: string;
  auditLogPath: string;
  settings: Settings;
  secrets: SecretsConfig;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export function getDefaultDataDir(): string {
  const override = process.env.GEMINI_MCP_DATA_DIR?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.join(os.homedir(), ".gemini-local-mcp");
}

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase());
}

export function validateBindSafety(settings: Settings): void {
  if (!isLoopbackHost(settings.listenHost) && !settings.allowNonLoopback) {
    throw new Error(
      `Refusing to bind to non-loopback address "${settings.listenHost}". ` +
        `Use "127.0.0.1" (recommended with Tailscale Funnel) or explicitly set allowNonLoopback: true.`,
    );
  }
  if (
    (settings.profile === "readonly" || settings.profile === "workspace") &&
    settings.allowedRoots.length === 0
  ) {
    throw new Error(
      `Profile "${settings.profile}" requires at least one directory in settings.allowedRoots (fail-closed).`,
    );
  }
}

export function createDefaultSettings(params: {
  publicHost: string;
  allowedRoots: string[];
  profile?: SecurityProfile;
  listenPort?: number;
  shellKind?: ShellKind;
}): Settings {
  const resolvedRoots = params.allowedRoots.map((r) => path.resolve(r));
  const profile = params.profile ?? "workspace";
  return SettingsSchema.parse({
    publicHost: params.publicHost.trim().toLowerCase(),
    listenHost: "127.0.0.1",
    listenPort: params.listenPort ?? 8020,
    profile,
    allowedRoots: resolvedRoots,
    defaultCwd: resolvedRoots[0] ?? os.homedir(),
    shell: {
      kind:
        params.shellKind ?? (process.platform === "win32" ? "pwsh" : "custom"),
      enabled: profile === "power",
    },
  });
}

export function loadRuntimeConfig(
  dataDir = getDefaultDataDir(),
): LoadedRuntimeConfig {
  const resolvedDataDir = path.resolve(dataDir);
  const settingsPath = path.join(resolvedDataDir, "settings.json");
  const secretsPath = path.join(resolvedDataDir, "secrets.json");
  const storePath = path.join(resolvedDataDir, "store.json");
  const auditLogPath = path.join(resolvedDataDir, "audit.jsonl");

  if (!fs.existsSync(settingsPath)) {
    throw new Error(
      `Missing settings file: ${settingsPath}. Run "gemini-local-mcp init" first.`,
    );
  }
  if (!fs.existsSync(secretsPath)) {
    throw new Error(
      `Missing secrets file: ${secretsPath}. Run "gemini-local-mcp init" first.`,
    );
  }

  const rawSettings = JSON.parse(
    fs.readFileSync(settingsPath, "utf8"),
  ) as unknown;
  const settings = SettingsSchema.parse(rawSettings);
  validateBindSafety(settings);

  const rawSecrets = JSON.parse(
    fs.readFileSync(secretsPath, "utf8"),
  ) as unknown;
  const secrets = SecretsSchema.parse(rawSecrets);

  return {
    dataDir: resolvedDataDir,
    settingsPath,
    secretsPath,
    storePath,
    auditLogPath,
    settings,
    secrets,
  };
}
