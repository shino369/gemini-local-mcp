import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Settings } from "../config.js";
import type { AuditLogger } from "../security/auditLogger.js";
import { buildSanitizedEnv } from "../security/envSanitizer.js";
import {
  hasSensitivePathComponent,
  isPathInsideDir,
  realpathWithNonExistentLeaf,
  toPosixPath,
} from "../security/pathGuard.js";
import {
  evaluatePathPermission,
  evaluateShellPermission,
  evaluateTaskPermission,
  isDeniedByUserRules,
  type PermissionContext,
} from "../security/permissions.js";

const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "__pycache__",
  "dist",
  "build",
  ".next",
]);

const RG_DENY_IGLOBS = [
  "!.env",
  "!.env.*",
  "!*.pem",
  "!*.key",
  "!*.p12",
  "!*.pfx",
  "!id_rsa*",
  "!id_dsa*",
  "!id_ecdsa*",
  "!id_ed25519*",
  "!credentials.json",
  "!secrets.json",
  "!store.json",
  "!owner_code",
  "!master_bearer",
  "!cookie_secret",
  "!npmrc",
  "!.npmrc",
  "!.netrc",
  "!Login Data",
  "!Local State",
  "!.git/**",
  "!.ssh/**",
  "!.aws/**",
  "!.gnupg/**",
  "!.kube/**",
  "!.gemini-local-mcp/**",
  "!mcp-auth-proxy/**",
];

function looksBinary(buf: Buffer): boolean {
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  for (let i = 0; i < sample.length; i++) {
    if (sample[i] === 0) return true;
  }
  return false;
}

function textResult(text: string, isError = false) {
  return {
    content: [{ type: "text" as const, text }],
    ...(isError ? { isError: true } : {}),
  };
}

function isDangerousNodeRegex(pattern: string): boolean {
  // Reject backreferences (\1..\9) and nested quantifiers that trigger V8 catastrophic backtracking.
  if (/\\[1-9]/.test(pattern)) return true;
  if (/\([^)]*[+*?][^)]*\)[+*{]/.test(pattern)) return true;
  if (/([+*?])\1/.test(pattern)) return true;
  return false;
}

function isPathBlockedForTraversal(
  candidatePath: string,
  permCtx: PermissionContext,
  tool: "List" | "Grep",
): boolean {
  if (hasSensitivePathComponent(candidatePath)) return true;
  const protectedDirs = [permCtx.dataDir, ...(permCtx.protectedDirs ?? [])];
  for (const dir of protectedDirs) {
    if (isPathInsideDir(candidatePath, realpathWithNonExistentLeaf(dir))) {
      return true;
    }
  }
  if (isDeniedByUserRules(permCtx.settings, tool, candidatePath)) return true;
  return false;
}

async function atomicWriteFile(
  filePath: string,
  content: string,
): Promise<void> {
  const prev = await fsp.stat(filePath).catch(() => null);
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  try {
    await fsp.writeFile(tmp, content, "utf8");
    if (prev && process.platform !== "win32") {
      await fsp.chmod(tmp, prev.mode & 0o7777);
    }
    const maxAttempts = process.platform === "win32" ? 5 : 1;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        await fsp.rename(tmp, filePath);
        return;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (attempt < maxAttempts && (code === "EPERM" || code === "EBUSY")) {
          await new Promise((r) => setTimeout(r, 25 * attempt));
          continue;
        }
        throw err;
      }
    }
  } catch (err) {
    await fsp.unlink(tmp).catch(() => {});
    throw err;
  }
}

function resolveShellCommand(
  settings: Settings,
  command: string,
  overrideExecutable?: string,
): { file: string; args: string[] } {
  const kind = settings.shell.kind;
  if (kind === "custom") {
    const file =
      overrideExecutable ??
      settings.shell.executable ??
      (process.platform === "win32" ? "pwsh.exe" : "/bin/bash");
    const isBashLike = /^(?:ba|z|da|k|a)?sh(?:\.exe)?$/i.test(
      path.basename(file),
    );
    return {
      file,
      // Use non-login `-c` so profile scripts do not re-inject stripped API keys.
      args: isBashLike
        ? ["-c", command]
        : ["-NoProfile", "-NonInteractive", "-Command", command],
    };
  }
  if (kind === "git-bash") {
    const file =
      overrideExecutable ??
      settings.shell.executable ??
      (process.platform === "win32"
        ? "C:\\Program Files\\Git\\bin\\bash.exe"
        : "/bin/bash");
    return { file, args: ["-c", command] };
  }
  if (kind === "powershell") {
    const file =
      overrideExecutable ?? settings.shell.executable ?? "powershell.exe";
    const wrapped = `[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); ${command}`;
    return {
      file,
      args: ["-NoProfile", "-NonInteractive", "-Command", wrapped],
    };
  }
  const file =
    overrideExecutable ??
    settings.shell.executable ??
    (process.platform === "win32" ? "pwsh.exe" : "pwsh");
  const wrapped = `[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); ${command}`;
  return { file, args: ["-NoProfile", "-NonInteractive", "-Command", wrapped] };
}

function killProcessTree(pid: number): void {
  if (process.platform === "win32") {
    const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
      windowsHide: true,
      stdio: "ignore",
    });
    killer.on("error", () => {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already exited.
      }
    });
    killer.unref();
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already exited.
      }
    }
  }
}

async function runProcessWithLimits(params: {
  file: string;
  args: string[];
  cwd: string;
  timeoutMs: number;
  maxOutputBytes: number;
  env: Record<string, string>;
}): Promise<{
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
}> {
  return new Promise((resolve, reject) => {
    const child = spawn(params.file, params.args, {
      cwd: params.cwd,
      shell: false,
      env: params.env,
      windowsHide: true,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) {
        killProcessTree(child.pid);
      } else {
        child.kill("SIGKILL");
      }
    }, params.timeoutMs);

    const onChunk = (target: Buffer[]) => (chunk: Buffer) => {
      if (truncated) return;
      const remaining = params.maxOutputBytes - totalBytes;
      if (remaining <= 0) {
        truncated = true;
        return;
      }
      if (chunk.length > remaining) {
        target.push(chunk.subarray(0, remaining));
        totalBytes += remaining;
        truncated = true;
      } else {
        target.push(chunk);
        totalBytes += chunk.length;
      }
    };

    child.stdout?.on("data", onChunk(stdoutChunks));
    child.stderr?.on("data", onChunk(stderrChunks));

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        timedOut,
        truncated,
      });
    });
  });
}

async function nodeFallbackSearch(params: {
  rootDir: string;
  permCtx: PermissionContext;
  query: string;
  isRegex: boolean;
  caseSensitive: boolean;
  maxMatches: number;
  maxReadBytes: number;
}): Promise<string[]> {
  if (params.isRegex && isDangerousNodeRegex(params.query)) {
    throw new Error(
      "Unsafe regex pattern rejected (nested quantifiers or backreferences).",
    );
  }
  const matches: string[] = [];
  const matcher = params.isRegex
    ? new RegExp(params.query, params.caseSensitive ? "" : "i")
    : null;
  const needle = params.caseSensitive
    ? params.query
    : params.query.toLowerCase();

  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > 8 || matches.length >= params.maxMatches) return;
    let entries: fs.Dirent[];
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (matches.length >= params.maxMatches) return;
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      if (isPathBlockedForTraversal(fullPath, params.permCtx, "Grep")) continue;

      if (entry.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(entry.name)) continue;
        await walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        let stat: fs.Stats;
        try {
          stat = await fsp.stat(fullPath);
        } catch {
          continue;
        }
        if (stat.size > params.maxReadBytes) continue;
        let buf: Buffer;
        try {
          buf = await fsp.readFile(fullPath);
        } catch {
          continue;
        }
        if (looksBinary(buf)) continue;
        const lines = buf.toString("utf8").split(/\r?\n/);
        const rel = toPosixPath(path.relative(params.rootDir, fullPath));
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!;
          const hit = matcher
            ? matcher.test(line)
            : (params.caseSensitive ? line : line.toLowerCase()).includes(
                needle,
              );
          if (hit) {
            matches.push(`${rel}:${i + 1}: ${line.slice(0, 300)}`);
            if (matches.length >= params.maxMatches) return;
          }
        }
      }
    }
  };

  const rootStat = await fsp.stat(params.rootDir);
  if (rootStat.isFile()) {
    // Check size BEFORE reading into memory to prevent single-file OOM.
    if (rootStat.size > params.maxReadBytes) {
      throw new Error(
        `File size (${rootStat.size} bytes) exceeds search limit (${params.maxReadBytes} bytes).`,
      );
    }
    const buf = await fsp.readFile(params.rootDir);
    if (!looksBinary(buf)) {
      const lines = buf.toString("utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        const hit = matcher
          ? matcher.test(line)
          : (params.caseSensitive ? line : line.toLowerCase()).includes(needle);
        if (hit) {
          matches.push(
            `${path.basename(params.rootDir)}:${i + 1}: ${line.slice(0, 300)}`,
          );
          if (matches.length >= params.maxMatches) break;
        }
      }
    }
  } else {
    await walk(params.rootDir, 0);
  }
  return matches;
}

function isRgLineAllowed(
  line: string,
  targetPath: string,
  targetIsFile: boolean,
  permCtx: PermissionContext,
): boolean {
  if (targetIsFile) return true;
  // rg with --with-filename outputs "<path>:<line>:<text>" (Windows drive letter C:\... has a colon at index 1).
  const m = line.match(/^((?:[a-zA-Z]:)?[^:]+):(\d+):/);
  if (m?.[1]) {
    const matchedFile = path.isAbsolute(m[1])
      ? m[1]
      : path.resolve(targetPath, m[1]);
    if (isPathBlockedForTraversal(matchedFile, permCtx, "Grep")) {
      return false;
    }
  }
  return true;
}

export async function runRipgrepSearch(params: {
  rgCommand?: string;
  rgArgs: string[];
  targetPath: string;
  targetIsFile: boolean;
  permCtx: PermissionContext;
  maxMatches: number;
  timeoutMs: number;
}): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const child = spawn(params.rgCommand ?? "rg", params.rgArgs, {
      shell: false,
      env: buildSanitizedEnv(),
      windowsHide: true,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });

    const lines: string[] = [];
    const decoder = new StringDecoder("utf8");
    let carry = "";
    let stderr = "";
    let stoppedEarly = false;
    let timedOut = false;
    let settled = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const stopChild = () => {
      child.stdout?.destroy();
      if (child.pid !== undefined) {
        killProcessTree(child.pid);
      } else {
        child.kill("SIGKILL");
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      stopChild();
    }, params.timeoutMs);

    const processLine = (rawLine: string) => {
      if (stoppedEarly) return;
      const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
      if (line.length === 0) return;
      if (
        isRgLineAllowed(
          line,
          params.targetPath,
          params.targetIsFile,
          params.permCtx,
        )
      ) {
        lines.push(line);
        if (lines.length >= params.maxMatches) {
          stoppedEarly = true;
          stopChild();
        }
      }
    };

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stoppedEarly) return;
      carry += decoder.write(chunk);
      let nlIdx = carry.indexOf("\n");
      while (nlIdx !== -1 && !stoppedEarly) {
        const line = carry.slice(0, nlIdx);
        carry = carry.slice(nlIdx + 1);
        processLine(line);
        nlIdx = carry.indexOf("\n");
      }
      if (carry.length > 64 * 1024) {
        carry = carry.slice(0, 64 * 1024);
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < 16 * 1024) {
        stderr += chunk.toString("utf8");
      }
    });

    child.on("error", (err) => {
      finish(() => reject(err));
    });

    child.on("close", (code) => {
      if (!stoppedEarly) {
        carry += decoder.end();
        if (carry.length > 0) {
          processLine(carry);
          carry = "";
        }
      }
      if (timedOut) {
        finish(() => reject(new Error("ripgrep timed out")));
        return;
      }
      if (stoppedEarly || code === 0) {
        finish(() => resolve(lines));
        return;
      }
      if (code === 1 || (code === 2 && lines.length > 0)) {
        finish(() => resolve(lines));
        return;
      }
      finish(() =>
        reject(
          new Error(
            stderr.trim() || `ripgrep exited with code ${String(code)}`,
          ),
        ),
      );
    });
  });
}

export interface RegisterToolsOptions {
  server: McpServer;
  permCtx: PermissionContext;
  audit: AuditLogger;
  clientId: string;
}

export function registerMcpTools(opts: RegisterToolsOptions): void {
  const { server, permCtx, audit, clientId } = opts;
  const { settings } = permCtx;

  // 1. list_files (always available)
  server.tool(
    "list_files",
    "List files and directories inside an allowed workspace path.",
    {
      path: z
        .string()
        .default(".")
        .describe(
          "Directory path (relative to defaultCwd or absolute within allowedRoots).",
        ),
      maxDepth: z.number().int().min(1).max(5).default(2),
      includeHidden: z.boolean().default(false),
    },
    async (args) => {
      const decision = evaluatePathPermission(permCtx, "List", args.path, true);
      if (!decision.allowed || !decision.resolvedPath) {
        audit.log({
          category: "tool",
          action: "list_files",
          decision: "deny",
          reason: decision.reason,
          clientId,
          details: { path: args.path },
        });
        return textResult(`Permission denied: ${decision.reason}`, true);
      }

      const rootDir = decision.resolvedPath;
      const rootStat = await fsp.stat(rootDir);
      if (!rootStat.isDirectory()) {
        return textResult("Error: Target path is not a directory.", true);
      }

      const results: string[] = [];
      let truncated = false;

      const walk = async (dir: string, depth: number): Promise<void> => {
        if (depth > args.maxDepth || truncated) return;
        let entries: fs.Dirent[];
        try {
          entries = await fsp.readdir(dir, { withFileTypes: true });
        } catch {
          return;
        }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          if (results.length >= settings.limits.maxListEntries) {
            truncated = true;
            return;
          }
          if (!args.includeHidden && entry.name.startsWith(".")) continue;
          const full = path.join(dir, entry.name);
          if (isPathBlockedForTraversal(full, permCtx, "List")) continue;
          const rel = toPosixPath(path.relative(rootDir, full));
          if (entry.isDirectory()) {
            results.push(`${rel}/`);
            if (
              !DEFAULT_SKIP_DIRS.has(entry.name) &&
              !entry.isSymbolicLink() &&
              depth < args.maxDepth
            ) {
              await walk(full, depth + 1);
            }
          } else {
            results.push(rel);
          }
        }
      };

      await walk(rootDir, 1);
      audit.log({
        category: "tool",
        action: "list_files",
        decision: "allow",
        clientId,
        details: { path: rootDir, count: results.length },
      });
      const header = `Root: ${rootDir} (${results.length} entries${truncated ? ", truncated" : ""})`;
      return textResult([header, ...results].join("\n"));
    },
  );

  // 2. read_file (always available)
  server.tool(
    "read_file",
    "Read a UTF-8 text file with line range slicing (blocks secrets and oversized/binary files).",
    {
      path: z.string().min(1).describe("File path to read."),
      offsetLine: z
        .number()
        .int()
        .min(1)
        .default(1)
        .describe("1-based starting line number."),
      limitLines: z
        .number()
        .int()
        .min(1)
        .max(500)
        .default(200)
        .describe("Maximum number of lines to return."),
    },
    async (args) => {
      const decision = evaluatePathPermission(permCtx, "Read", args.path, true);
      if (!decision.allowed || !decision.resolvedPath) {
        audit.log({
          category: "tool",
          action: "read_file",
          decision: "deny",
          reason: decision.reason,
          clientId,
          details: { path: args.path },
        });
        return textResult(`Permission denied: ${decision.reason}`, true);
      }

      const filePath = decision.resolvedPath;
      const stat = await fsp.stat(filePath);
      if (!stat.isFile()) {
        return textResult("Error: Target path is not a regular file.", true);
      }
      if (stat.size > settings.limits.maxReadBytes) {
        return textResult(
          `Error: File size (${stat.size} bytes) exceeds limit (${settings.limits.maxReadBytes} bytes).`,
          true,
        );
      }

      const buf = await fsp.readFile(filePath);
      if (looksBinary(buf)) {
        return textResult(
          "Error: Binary files cannot be read with read_file.",
          true,
        );
      }

      const allLines = buf.toString("utf8").split(/\r?\n/);
      const startIdx = args.offsetLine - 1;
      const slice = allLines.slice(startIdx, startIdx + args.limitLines);
      const formatted = slice
        .map((line, idx) => `${startIdx + idx + 1}: ${line}`)
        .join("\n");

      audit.log({
        category: "tool",
        action: "read_file",
        decision: "allow",
        clientId,
        details: {
          path: filePath,
          offsetLine: args.offsetLine,
          returnedLines: slice.length,
        },
      });

      const footer = `\n--- Showing lines ${args.offsetLine}-${startIdx + slice.length} of ${allLines.length} ---`;
      return textResult(`${formatted}${footer}`);
    },
  );

  // 3. search_files (always available; uses rg if installed, otherwise pure Node.js)
  server.tool(
    "search_files",
    "Search text inside an allowed workspace directory (literal by default; regex optional).",
    {
      query: z
        .string()
        .min(1)
        .max(128)
        .describe("Text or regex pattern to search for."),
      path: z.string().default(".").describe("Directory or file to search."),
      isRegex: z.boolean().default(false),
      caseSensitive: z.boolean().default(false),
    },
    async (args) => {
      const decision = evaluatePathPermission(permCtx, "Grep", args.path, true);
      if (!decision.allowed || !decision.resolvedPath) {
        audit.log({
          category: "tool",
          action: "search_files",
          decision: "deny",
          reason: decision.reason,
          clientId,
          details: { path: args.path },
        });
        return textResult(`Permission denied: ${decision.reason}`, true);
      }

      const targetPath = decision.resolvedPath;
      const targetStat = await fsp.stat(targetPath);
      const targetIsFile = targetStat.isFile();
      if (targetIsFile && targetStat.size > settings.limits.maxReadBytes) {
        return textResult(
          `Search error: File size (${targetStat.size} bytes) exceeds search limit (${settings.limits.maxReadBytes} bytes).`,
          true,
        );
      }
      let lines: string[] = [];

      let usedRg = false;
      try {
        const rgArgs = [
          "--line-number",
          "--no-heading",
          "--with-filename",
          "--color",
          "never",
          "--max-columns",
          "300",
          "--max-columns-preview",
          "--max-count",
          String(settings.limits.maxSearchMatches),
          ...(args.isRegex ? [] : ["--fixed-strings"]),
          ...(args.caseSensitive ? [] : ["--ignore-case"]),
          ...RG_DENY_IGLOBS.flatMap((g) => ["--iglob", g]),
          "--",
          args.query,
          targetPath,
        ];
        lines = await runRipgrepSearch({
          rgArgs,
          targetPath,
          targetIsFile,
          permCtx,
          maxMatches: settings.limits.maxSearchMatches,
          timeoutMs: 10_000,
        });
        usedRg = true;
      } catch (err) {
        const e = err as { code?: number | string; message?: string };
        if (e.code !== "ENOENT") {
          // Only fall back to Node when rg is NOT installed (ENOENT).
          // Do NOT fall back on rg exit code 2 (invalid regex/backref) or timeout!
          return textResult(
            `Search error: ${e.message ?? "ripgrep failed"}`,
            true,
          );
        }
      }

      if (!usedRg) {
        try {
          lines = await nodeFallbackSearch({
            rootDir: targetPath,
            permCtx,
            query: args.query,
            isRegex: args.isRegex,
            caseSensitive: args.caseSensitive,
            maxMatches: settings.limits.maxSearchMatches,
            maxReadBytes: settings.limits.maxReadBytes,
          });
        } catch (err) {
          return textResult(`Search error: ${(err as Error).message}`, true);
        }
      }

      audit.log({
        category: "tool",
        action: "search_files",
        decision: "allow",
        clientId,
        details: {
          path: targetPath,
          engine: usedRg ? "rg" : "node",
          matches: lines.length,
        },
      });

      if (lines.length === 0) {
        return textResult("No matches found.");
      }
      return textResult(lines.join("\n"));
    },
  );

  // Stop here for readonly profile: do not even expose mutating/execution tools!
  if (settings.profile === "readonly") {
    return;
  }

  // 4. edit_file (workspace & power)
  server.tool(
    "edit_file",
    "Replace an exact string in an existing file inside an allowed workspace path.",
    {
      path: z.string().min(1),
      oldString: z.string().min(1),
      newString: z.string(),
      replaceAll: z.boolean().default(false),
    },
    async (args) => {
      const decision = evaluatePathPermission(permCtx, "Edit", args.path, true);
      if (!decision.allowed || !decision.resolvedPath) {
        audit.log({
          category: "tool",
          action: "edit_file",
          decision: "deny",
          reason: decision.reason,
          clientId,
          details: { path: args.path },
        });
        return textResult(`Permission denied: ${decision.reason}`, true);
      }

      const filePath = decision.resolvedPath;
      const stat = await fsp.stat(filePath);
      if (!stat.isFile()) {
        return textResult("Error: Target path is not a regular file.", true);
      }
      if (stat.size > settings.limits.maxWriteBytes) {
        return textResult(
          `Error: File exceeds maxWriteBytes (${settings.limits.maxWriteBytes}).`,
          true,
        );
      }

      const rawBuf = await fsp.readFile(filePath);
      if (looksBinary(rawBuf)) {
        return textResult(
          "Error: Binary files cannot be edited with edit_file.",
          true,
        );
      }
      const raw = rawBuf.toString("utf8");

      const occurrences = raw.split(args.oldString).length - 1;
      if (occurrences === 0) {
        return textResult("Error: oldString not found in file.", true);
      }
      if (!args.replaceAll && occurrences > 1) {
        return textResult(
          `Error: oldString matched ${occurrences} times. Provide more surrounding context or set replaceAll=true.`,
          true,
        );
      }

      // Use callback replacer so `$&`, `$$`, `$'` in newString are inserted literally.
      const updated = args.replaceAll
        ? raw.split(args.oldString).join(args.newString)
        : raw.replace(args.oldString, () => args.newString);
      if (Buffer.byteLength(updated, "utf8") > settings.limits.maxWriteBytes) {
        return textResult(
          `Error: Resulting file exceeds maxWriteBytes (${settings.limits.maxWriteBytes}).`,
          true,
        );
      }

      await atomicWriteFile(filePath, updated);

      audit.log({
        category: "tool",
        action: "edit_file",
        decision: "allow",
        clientId,
        details: {
          path: filePath,
          replacements: args.replaceAll ? occurrences : 1,
        },
      });
      return textResult(
        `Updated ${filePath} (${args.replaceAll ? occurrences : 1} replacement(s)).`,
      );
    },
  );

  // 5. write_file (workspace & power)
  server.tool(
    "write_file",
    "Create or overwrite a UTF-8 text file inside an allowed workspace path.",
    {
      path: z.string().min(1),
      content: z.string(),
      createDirs: z.boolean().default(true),
    },
    async (args) => {
      if (
        Buffer.byteLength(args.content, "utf8") > settings.limits.maxWriteBytes
      ) {
        return textResult(
          `Error: Content exceeds maxWriteBytes (${settings.limits.maxWriteBytes}).`,
          true,
        );
      }

      const decision = evaluatePathPermission(
        permCtx,
        "Write",
        args.path,
        false,
      );
      if (!decision.allowed || !decision.resolvedPath) {
        audit.log({
          category: "tool",
          action: "write_file",
          decision: "deny",
          reason: decision.reason,
          clientId,
          details: { path: args.path },
        });
        return textResult(`Permission denied: ${decision.reason}`, true);
      }

      const filePath = decision.resolvedPath;
      if (args.createDirs) {
        await fsp.mkdir(path.dirname(filePath), { recursive: true });
      }
      await atomicWriteFile(filePath, args.content);

      audit.log({
        category: "tool",
        action: "write_file",
        decision: "allow",
        clientId,
        details: {
          path: filePath,
          bytes: Buffer.byteLength(args.content, "utf8"),
        },
      });
      return textResult(
        `Wrote ${Buffer.byteLength(args.content, "utf8")} bytes to ${filePath}.`,
      );
    },
  );

  // 6. run_task (predefined safe commands with shell: false and no arbitrary args)
  const taskNames = Object.keys(settings.tasks);
  if (taskNames.length > 0) {
    const taskEnum = z.enum(taskNames as [string, ...string[]]);
    server.tool(
      "run_task",
      `Run a pre-approved task defined in settings.json (${taskNames.join(", ")}).`,
      {
        taskName: taskEnum,
        cwd: z
          .string()
          .optional()
          .describe("Optional working directory inside allowedRoots."),
      },
      async (args) => {
        const decision = evaluateTaskPermission(permCtx, args.taskName);
        if (!decision.allowed) {
          audit.log({
            category: "tool",
            action: "run_task",
            decision: "deny",
            reason: decision.reason,
            clientId,
            details: { taskName: args.taskName },
          });
          return textResult(`Permission denied: ${decision.reason}`, true);
        }

        const spec = settings.tasks[args.taskName]!;
        const targetCwd =
          args.cwd ??
          spec.cwd ??
          settings.defaultCwd ??
          settings.allowedRoots[0] ??
          process.cwd();
        const cwdCheck = evaluatePathPermission(
          permCtx,
          "List",
          targetCwd,
          true,
        );
        if (!cwdCheck.allowed || !cwdCheck.resolvedPath) {
          audit.log({
            category: "tool",
            action: "run_task",
            decision: "deny",
            reason: cwdCheck.reason,
            clientId,
            details: { taskName: args.taskName, cwd: targetCwd },
          });
          return textResult(
            `Working directory denied: ${cwdCheck.reason}`,
            true,
          );
        }

        let result;
        try {
          result = await runProcessWithLimits({
            file: spec.command,
            args: spec.args,
            cwd: cwdCheck.resolvedPath,
            timeoutMs: spec.timeoutMs,
            maxOutputBytes: settings.shell.maxOutputBytes,
            env: buildSanitizedEnv(),
          });
        } catch (err) {
          audit.log({
            category: "tool",
            action: "run_task",
            decision: "error",
            reason: (err as Error).message,
            clientId,
            details: { taskName: args.taskName },
          });
          return textResult(
            `Task launch error (${spec.command}): ${(err as Error).message}`,
            true,
          );
        }

        audit.log({
          category: "tool",
          action: "run_task",
          decision: "allow",
          clientId,
          details: {
            taskName: args.taskName,
            exitCode: result.exitCode,
            timedOut: result.timedOut,
          },
        });

        const output = [
          `exitCode: ${result.exitCode ?? "null"}${result.timedOut ? " (TIMED OUT)" : ""}${result.truncated ? " (TRUNCATED)" : ""}`,
          result.stdout ? `--- stdout ---\n${result.stdout}` : "",
          result.stderr ? `--- stderr ---\n${result.stderr}` : "",
        ]
          .filter(Boolean)
          .join("\n");
        return textResult(output, result.exitCode !== 0 || result.timedOut);
      },
    );
  }

  // 7. run_shell (only exposed when shell.enabled === true)
  if (settings.shell.enabled) {
    server.tool(
      "run_shell",
      `Run a local shell command (${settings.shell.kind}) with deny-first guardrails and sanitized environment.`,
      {
        command: z.string().min(1).max(8192),
        cwd: z.string().optional(),
        timeoutMs: z
          .number()
          .int()
          .min(1000)
          .max(settings.shell.timeoutMs)
          .optional(),
      },
      async (args) => {
        const decision = evaluateShellPermission(
          permCtx,
          args.command,
          args.cwd,
        );
        if (!decision.allowed || !decision.resolvedPath) {
          audit.log({
            category: "tool",
            action: "run_shell",
            decision: "deny",
            reason: decision.reason,
            clientId,
            details: { command: args.command, cwd: args.cwd },
          });
          return textResult(`Permission denied: ${decision.reason}`, true);
        }

        const primary = resolveShellCommand(settings, args.command);
        const execOpts = {
          cwd: decision.resolvedPath,
          timeoutMs: Math.min(
            args.timeoutMs ?? settings.shell.timeoutMs,
            settings.shell.timeoutMs,
          ),
          maxOutputBytes: settings.shell.maxOutputBytes,
          env: buildSanitizedEnv(),
        };

        let result;
        try {
          result = await runProcessWithLimits({
            file: primary.file,
            args: primary.args,
            ...execOpts,
          });
        } catch (err) {
          const e = err as NodeJS.ErrnoException;
          // Auto-fallback from pwsh.exe -> powershell.exe on stock Windows installs without PS 7.
          if (
            e.code === "ENOENT" &&
            process.platform === "win32" &&
            settings.shell.kind === "pwsh" &&
            !settings.shell.executable
          ) {
            const fallback = resolveShellCommand(
              settings,
              args.command,
              "powershell.exe",
            );
            try {
              result = await runProcessWithLimits({
                file: fallback.file,
                args: fallback.args,
                ...execOpts,
              });
            } catch (fbErr) {
              audit.log({
                category: "tool",
                action: "run_shell",
                decision: "error",
                reason: (fbErr as Error).message,
                clientId,
              });
              return textResult(
                `Shell launch error (${fallback.file}): ${(fbErr as Error).message}`,
                true,
              );
            }
          } else {
            audit.log({
              category: "tool",
              action: "run_shell",
              decision: "error",
              reason: e.message,
              clientId,
            });
            return textResult(
              `Shell launch error (${primary.file}): ${e.message}`,
              true,
            );
          }
        }

        audit.log({
          category: "tool",
          action: "run_shell",
          decision: "allow",
          clientId,
          details: {
            command: args.command,
            cwd: decision.resolvedPath,
            exitCode: result.exitCode,
            timedOut: result.timedOut,
          },
        });

        const output = [
          `exitCode: ${result.exitCode ?? "null"}${result.timedOut ? " (TIMED OUT)" : ""}${result.truncated ? " (TRUNCATED)" : ""}`,
          result.stdout ? `--- stdout ---\n${result.stdout}` : "",
          result.stderr ? `--- stderr ---\n${result.stderr}` : "",
        ]
          .filter(Boolean)
          .join("\n");
        return textResult(output, result.exitCode !== 0 || result.timedOut);
      },
    );
  }
}
