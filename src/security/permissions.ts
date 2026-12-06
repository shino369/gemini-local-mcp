import path from "node:path";
import type { Settings } from "../config.js";
import {
  PathGuardError,
  realpathWithNonExistentLeaf,
  resolveSafePath,
  toPosixPath,
} from "./pathGuard.js";

export type PermissionTool =
  "Read" | "List" | "Grep" | "Edit" | "Write" | "RunTask" | "Shell";

export interface PermissionDecision {
  allowed: boolean;
  reason?: string;
  resolvedPath?: string;
}

const HARD_DENY_SHELL_PATTERNS: Array<{ name: string; re: RegExp }> = [
  // PowerShell encoded command (official -ec alias and any prefix of -EncodedCommand)
  {
    name: "powershell_encoded_command",
    re: /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*?(?:^|\s)[-/](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)(?:\s|$)/i,
  },
  // PowerShell download/execute cradle
  {
    name: "powershell_iex_cradle",
    re: /\b(?:iex|invoke-expression)\b/i,
  },
  // Pipe from curl/wget/iwr/irm to any shell
  {
    name: "pipe_to_shell",
    re: /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell|cmd|iex)\b/i,
  },
  // Destructive filesystem/disk commands
  {
    name: "rm_root_or_home",
    re: /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\s+(?:\/(?:\s|$|\*)|~(?:\s|$|\/|\*)|[a-zA-Z]:[\\/]*(?:\s|$|\*))/i,
  },
  {
    name: "windows_format_diskpart",
    re: /\b(?:format\.com|format\s+[a-zA-Z]:|diskpart|bcdedit|vssadmin\s+delete)\b/i,
  },
  {
    name: "windows_registry_write",
    re: /\breg(?:\.exe)?\s+(?:add|delete|import|restore)\b/i,
  },
  {
    name: "system_power",
    re: /\b(?:shutdown|reboot|restart-computer|stop-computer)\b/i,
  },
  // Credential / sensitive store harvesting via shell
  {
    name: "sensitive_store_access",
    re: /(?:^|[\s"'/\\])(?:\.gemini-local-mcp|secrets\.json|store\.json|owner_code|master_bearer|cookie_secret|\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]credentials)/i,
  },
  // Reading .env directly via shell
  {
    name: "dotenv_shell_access",
    re: /(?:^|[\s"'/\\])\.env(?:\.(?!example\b|sample\b|template\b)[a-zA-Z0-9._-]+)?(?:$|[\s"'`;&|])/i,
  },
];

// Metacharacters disallowed in strict workspace allowlist shell mode.
const WORKSPACE_SHELL_FORBIDDEN_META = /[&|;<>`$\n\r(){}[\]*?~\u2010-\u2015]/;

function globToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\?]/g, "\\$&")
    .replace(/\*\*/g, "<<<DOUBLESTAR>>>")
    .replace(/\*/g, "[^/]*")
    .replace(/<<<DOUBLESTAR>>>/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

/**
 * Normalize shell obfuscation tricks:
 * - PowerShell backtick escapes (`i`ex` -> `iex`)
 * - cmd caret escapes (`r^m` -> `rm`)
 * - Unicode dashes (en-dash/em-dash -> ASCII `-`)
 * - Simple quote splitting (`"r""m"` -> `rm`)
 */
export function normalizeShellForInspection(segment: string): string {
  return segment
    .replace(/[\u2010-\u2015\u2212]/g, "-")
    .replace(/[`^"']/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Split a compound shell command into individual command segments across
 * &&, ||, &, ;, |, newlines, and extract command substitutions $(...), @(...), <(...), (...), `...`.
 */
export function splitShellSegments(command: string): string[] {
  const segments: string[] = [];
  const rawParts = command.split(/\r?\n|&&|\|\||&|;|\|/);
  for (const part of rawParts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    segments.push(trimmed);

    for (const m of trimmed.matchAll(/[$@<>]?\(([^()]+)\)/g)) {
      if (m[1]?.trim()) segments.push(m[1].trim());
    }
    for (const m of trimmed.matchAll(/`([^`]+)`/g)) {
      if (m[1]?.trim()) segments.push(m[1].trim());
    }
  }
  return segments;
}

export function matchPermissionRule(
  rule: string,
  tool: PermissionTool,
  normalizedTarget: string,
): boolean {
  const m = rule.trim().match(/^([A-Za-z]+)(?:\((.*)\))?$/);
  if (!m) return false;
  const [, rawRuleTool, ruleArg] = m;
  // Support "Bash" as an alias for "Shell" for Claude Code settings.json familiarity.
  const ruleTool = rawRuleTool === "Bash" ? "Shell" : rawRuleTool;
  if (ruleTool !== tool) return false;
  if (!ruleArg || ruleArg === "*") return true;

  if (tool === "Shell") {
    const cmdPattern = ruleArg
      .trim()
      .replace(/[.+^${}()|[\]\\?]/g, "\\$&")
      .replace(/\*/g, ".*");
    const re = new RegExp(`^${cmdPattern}$`, "i");
    return (
      re.test(normalizedTarget.trim()) ||
      re.test(normalizeShellForInspection(normalizedTarget))
    );
  }

  if (tool === "RunTask") {
    return globToRegex(ruleArg.trim()).test(normalizedTarget.trim());
  }

  const posixRule = toPosixPath(ruleArg.trim());
  const posixTarget = toPosixPath(normalizedTarget);
  return globToRegex(posixRule).test(posixTarget);
}

export interface PermissionContext {
  settings: Settings;
  dataDir: string;
  protectedDirs?: string[];
  grantedScopes?: string[];
}

export function isDeniedByUserRules(
  settings: Settings,
  tool: "Read" | "List" | "Grep" | "Edit" | "Write",
  resolvedPath: string,
): string | null {
  const posixTarget = toPosixPath(resolvedPath);
  // Grep reads file contents, so any user Read(...) deny rule must also block Grep.
  const tools: PermissionTool[] = tool === "Grep" ? ["Grep", "Read"] : [tool];
  for (const rule of settings.permissions.deny) {
    if (tools.some((t) => matchPermissionRule(rule, t, posixTarget))) {
      return rule;
    }
  }
  return null;
}

export function evaluatePathPermission(
  ctx: PermissionContext,
  tool: "Read" | "List" | "Grep" | "Edit" | "Write",
  userPath: string,
  mustExist = false,
): PermissionDecision {
  const { settings } = ctx;

  // Enforce OAuth scope when present: mutating tools require mcp:write.
  if (
    (tool === "Edit" || tool === "Write") &&
    ctx.grantedScopes &&
    !ctx.grantedScopes.includes("mcp:write")
  ) {
    return { allowed: false, reason: "insufficient_scope:mcp:write" };
  }

  // Profile gate: readonly forbids any write/edit.
  if (
    settings.profile === "readonly" &&
    (tool === "Edit" || tool === "Write")
  ) {
    return { allowed: false, reason: "profile_readonly_blocks_writes" };
  }

  const baseDir =
    settings.defaultCwd ?? settings.allowedRoots[0] ?? process.cwd();
  const enforceAllowedRoots =
    settings.profile !== "power" || settings.allowedRoots.length > 0;

  let resolvedPath: string;
  try {
    resolvedPath = resolveSafePath(userPath, {
      baseDir,
      allowedRoots: settings.allowedRoots,
      protectedDirs: [ctx.dataDir, ...(ctx.protectedDirs ?? [])],
      enforceAllowedRoots,
      mustExist,
    });
  } catch (err) {
    if (err instanceof PathGuardError) {
      return { allowed: false, reason: err.code };
    }
    throw err;
  }

  // 1. Deny rules always win (even in power mode).
  const deniedRule = isDeniedByUserRules(settings, tool, resolvedPath);
  if (deniedRule) {
    return { allowed: false, reason: `denied_by_rule:${deniedRule}` };
  }

  // 2. Profile policy.
  if (settings.profile === "power") {
    return { allowed: true, resolvedPath };
  }

  const posixTarget = toPosixPath(resolvedPath);
  const allowed = settings.permissions.allow.some((rule) =>
    matchPermissionRule(rule, tool, posixTarget),
  );
  return allowed
    ? { allowed: true, resolvedPath }
    : { allowed: false, reason: "not_in_allowlist" };
}

export function evaluateTaskPermission(
  ctx: PermissionContext,
  taskName: string,
): PermissionDecision {
  const { settings } = ctx;
  if (ctx.grantedScopes && !ctx.grantedScopes.includes("mcp:write")) {
    return { allowed: false, reason: "insufficient_scope:mcp:write" };
  }
  if (settings.profile === "readonly") {
    return { allowed: false, reason: "profile_readonly_blocks_tasks" };
  }
  if (!Object.prototype.hasOwnProperty.call(settings.tasks, taskName)) {
    return { allowed: false, reason: "unknown_task" };
  }
  for (const rule of settings.permissions.deny) {
    if (matchPermissionRule(rule, "RunTask", taskName)) {
      return { allowed: false, reason: `denied_by_rule:${rule}` };
    }
  }
  if (settings.profile === "power") {
    return { allowed: true };
  }
  const allowed = settings.permissions.allow.some((rule) =>
    matchPermissionRule(rule, "RunTask", taskName),
  );
  return allowed
    ? { allowed: true }
    : { allowed: false, reason: "not_in_allowlist" };
}

export function evaluateShellPermission(
  ctx: PermissionContext,
  command: string,
  cwd?: string,
): PermissionDecision {
  const { settings } = ctx;

  if (ctx.grantedScopes && !ctx.grantedScopes.includes("mcp:write")) {
    return { allowed: false, reason: "insufficient_scope:mcp:write" };
  }
  if (settings.profile === "readonly") {
    return { allowed: false, reason: "profile_readonly_blocks_shell" };
  }
  if (!settings.shell.enabled) {
    return { allowed: false, reason: "shell_disabled_in_settings" };
  }
  if (!command || command.trim().length === 0) {
    return { allowed: false, reason: "empty_command" };
  }

  // Validate cwd using resolveSafePath so relative cwd resolves from defaultCwd
  // and protectedDirs / sensitive dirs / UNC / ADS are consistently enforced.
  const baseDir =
    settings.defaultCwd ?? settings.allowedRoots[0] ?? process.cwd();
  const targetCwd = cwd ?? baseDir;
  let resolvedCwd: string;
  try {
    resolvedCwd = resolveSafePath(targetCwd, {
      baseDir,
      allowedRoots: settings.allowedRoots,
      protectedDirs: [ctx.dataDir, ...(ctx.protectedDirs ?? [])],
      enforceAllowedRoots:
        settings.profile !== "power" || settings.allowedRoots.length > 0,
      mustExist: true,
    });
  } catch (err) {
    if (err instanceof PathGuardError) {
      return {
        allowed: false,
        reason:
          err.code === "OUTSIDE_ALLOWED_ROOTS"
            ? "CWD_OUTSIDE_ALLOWED_ROOTS"
            : err.code,
      };
    }
    throw err;
  }

  // Block references to protected directories inside command text (both raw resolved path
  // and symlink-resolved realpath, e.g. /var/... and /private/var/... on macOS).
  const normalizedFull = normalizeShellForInspection(command);
  const normCmdLower = toPosixPath(command).toLowerCase();
  const normStrippedLower = toPosixPath(normalizedFull).toLowerCase();
  for (const dir of [ctx.dataDir, ...(ctx.protectedDirs ?? [])]) {
    const dirVariants = new Set([
      toPosixPath(path.resolve(dir)).toLowerCase(),
      toPosixPath(realpathWithNonExistentLeaf(dir)).toLowerCase(),
    ]);
    for (const dirLower of dirVariants) {
      if (
        normCmdLower.includes(dirLower) ||
        normStrippedLower.includes(dirLower)
      ) {
        return {
          allowed: false,
          reason: "PROTECTED_SERVER_DIRECTORY_IN_COMMAND",
        };
      }
    }
  }

  // Check whole command, normalized command, AND every split segment against hardcoded safety patterns.
  const segments = splitShellSegments(command);
  const candidates = [
    command,
    normalizedFull,
    ...segments,
    ...segments.map(normalizeShellForInspection),
  ];

  for (const candidate of candidates) {
    for (const hardRule of HARD_DENY_SHELL_PATTERNS) {
      if (hardRule.re.test(candidate)) {
        return { allowed: false, reason: `hard_denied:${hardRule.name}` };
      }
    }
  }

  // Check user deny rules against whole command, normalized command, and every segment.
  for (const rule of settings.permissions.deny) {
    for (const candidate of [command.trim(), normalizedFull, ...segments]) {
      if (matchPermissionRule(rule, "Shell", candidate)) {
        return { allowed: false, reason: `denied_by_rule:${rule}` };
      }
    }
  }

  // Power mode: bypassPermissions after hardcoded + deny rules pass.
  if (settings.profile === "power") {
    return { allowed: true, resolvedPath: resolvedCwd };
  }

  // Workspace allowlist mode: forbid shell metacharacters outright (use run_task for complex workflows)
  // to prevent subexpression/backtick/redirection/backgrounding escapes like `git status @(whoami)` or `git status & evil`.
  if (WORKSPACE_SHELL_FORBIDDEN_META.test(command)) {
    return {
      allowed: false,
      reason: "shell_metacharacters_forbidden_in_workspace_mode",
    };
  }

  const trimmed = command.trim();
  const allowed = settings.permissions.allow.some((rule) =>
    matchPermissionRule(rule, "Shell", trimmed),
  );
  return allowed
    ? { allowed: true, resolvedPath: resolvedCwd }
    : { allowed: false, reason: "not_in_allowlist" };
}
