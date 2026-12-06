import fs from "node:fs";
import path from "node:path";

const WINDOWS_RESERVED_NAMES = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;

export const HARD_DENIED_BASENAMES: RegExp[] = [
  /^\.env$/i,
  /^\.env\.(?!example$|sample$|template$).+/i,
  /\.pem$/i,
  /\.key$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /^credentials\.json$/i,
  /^secrets\.json$/i,
  /^store\.json$/i,
  /^owner_code$/i,
  /^master_bearer$/i,
  /^cookie_secret$/i,
  /^npmrc$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
  /^login data$/i,
  /^local state$/i,
];

export const HARD_DENIED_DIR_SEGMENTS: RegExp[] = [
  /^\.git$/i,
  /^\.ssh$/i,
  /^\.aws$/i,
  /^\.gnupg$/i,
  /^\.kube$/i,
  /^\.gemini-local-mcp$/i,
  /^mcp-auth-proxy$/i,
];

export class PathGuardError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = "PathGuardError";
  }
}

export function normalizeForComparison(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function toPosixPath(p: string): string {
  return p.replace(/\\/g, "/");
}

/**
 * Exact directory containment check without prefix-collision bugs
 * (e.g. C:\mcp will NOT falsely match C:\mcp-other).
 */
export function isPathInsideDir(
  targetPath: string,
  parentDir: string,
): boolean {
  const normTarget = normalizeForComparison(targetPath);
  const normParent = normalizeForComparison(parentDir);
  const rel = path.relative(normParent, normTarget);
  if (rel === "") return true;
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Resolve symlinks/junctions even when the final target file or intermediate
 * subdirectories do not yet exist (needed for Write tool).
 */
export function realpathWithNonExistentLeaf(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  const trailingSegments: string[] = [];
  let cursor = resolved;

  while (true) {
    try {
      // Use native realpath so macOS APFS returns canonical on-disk casing and
      // Windows expands 8.3 short names (e.g. GIT~1 -> .git).
      const realBase = fs.realpathSync.native(cursor);
      return trailingSegments.length > 0
        ? path.join(realBase, ...trailingSegments.reverse())
        : realBase;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") {
        throw err;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return resolved;
      }
      trailingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

export function hasSensitivePathComponent(resolvedPath: string): string | null {
  const parts = toPosixPath(resolvedPath)
    .split("/")
    .filter((s) => s.length > 0);
  if (parts.length === 0) return null;

  // Strip Windows trailing dots/spaces when checking sensitive names as defense in depth.
  const normalizeSeg = (s: string) =>
    process.platform === "win32" ? s.replace(/[. ]+$/, "") : s;
  const base = normalizeSeg(parts[parts.length - 1]!);
  for (const re of HARD_DENIED_BASENAMES) {
    if (re.test(base)) {
      return `sensitive_file:${base}`;
    }
  }
  for (const rawSeg of parts) {
    const segment = normalizeSeg(rawSeg);
    for (const re of HARD_DENIED_DIR_SEGMENTS) {
      if (re.test(segment)) {
        return `sensitive_directory:${segment}`;
      }
    }
  }
  return null;
}

export interface PathGuardOptions {
  baseDir: string;
  allowedRoots: string[];
  protectedDirs: string[];
  enforceAllowedRoots: boolean;
  mustExist?: boolean;
}

export function resolveSafePath(
  userPath: string,
  opts: PathGuardOptions,
): string {
  if (typeof userPath !== "string" || userPath.trim().length === 0) {
    throw new PathGuardError(
      "INVALID_PATH",
      "Path must be a non-empty string.",
    );
  }
  if (/[\0\r\n]/.test(userPath)) {
    throw new PathGuardError(
      "INVALID_PATH",
      "Path contains illegal control characters.",
    );
  }

  const trimmed = userPath.trim();

  // Block ALL UNC / network paths including mixed slashes (\\, //, /\, \/).
  if (/^[\\/]{2}/.test(trimmed)) {
    throw new PathGuardError(
      "UNC_PATH_BLOCKED",
      "Network / UNC paths are not allowed.",
    );
  }

  // Block Windows drive-relative paths like "C:foo" (missing separator after colon).
  if (/^[a-zA-Z]:(?![\\/])/.test(trimmed)) {
    throw new PathGuardError(
      "DRIVE_RELATIVE_BLOCKED",
      "Windows drive-relative paths are not allowed.",
    );
  }

  // Block Windows Alternate Data Streams (e.g. file.txt:hidden), allowing drive letter C:\
  const withoutDrive = trimmed.replace(/^[a-zA-Z]:/, "");
  if (withoutDrive.includes(":")) {
    throw new PathGuardError(
      "ADS_BLOCKED",
      "Windows Alternate Data Streams are not allowed.",
    );
  }

  // On Windows, reject trailing dots/spaces in any segment (Win32 silently strips them,
  // enabling bypasses like ".env." or ".ssh./key") and reserved device names in any segment.
  if (process.platform === "win32") {
    const rawSegments = userPath.split(/[\\/]+/).filter(Boolean);
    for (const seg of rawSegments) {
      if (seg === "." || seg === "..") continue;
      if (/^[a-zA-Z]:$/.test(seg)) continue;
      if (/[. ]$/.test(seg)) {
        throw new PathGuardError(
          "TRAILING_DOT_OR_SPACE_BLOCKED",
          "Path segments ending with dots or spaces are not allowed on Windows.",
        );
      }
      const cleaned = seg.replace(/[. ]+$/, "");
      if (WINDOWS_RESERVED_NAMES.test(cleaned)) {
        throw new PathGuardError(
          "RESERVED_DEVICE_NAME",
          "Windows reserved device names are not allowed.",
        );
      }
    }
  }

  const candidate = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(opts.baseDir, trimmed);

  // Double-check resolved candidate cannot touch UNC/SMB before any fs.* call.
  if (/^[\\/]{2}/.test(candidate)) {
    throw new PathGuardError(
      "UNC_PATH_BLOCKED",
      "Network / UNC paths are not allowed.",
    );
  }

  const realTarget = realpathWithNonExistentLeaf(candidate);

  // 1. Hardcoded protection of server config/secrets/store/install directories (cannot be bypassed).
  for (const protectedDir of opts.protectedDirs) {
    const realProtected = realpathWithNonExistentLeaf(protectedDir);
    if (isPathInsideDir(realTarget, realProtected)) {
      throw new PathGuardError(
        "PROTECTED_SERVER_DIRECTORY",
        "Access to the MCP server configuration/state/install directory is forbidden.",
      );
    }
  }

  // 2. Hardcoded sensitive filename / directory guard.
  const sensitiveReason = hasSensitivePathComponent(realTarget);
  if (sensitiveReason) {
    throw new PathGuardError(
      "SENSITIVE_FILE_BLOCKED",
      `Access to sensitive path blocked (${sensitiveReason}).`,
    );
  }

  // 3. Allowed root boundary enforcement.
  if (opts.enforceAllowedRoots) {
    if (opts.allowedRoots.length === 0) {
      throw new PathGuardError(
        "NO_ALLOWED_ROOTS",
        "No allowedRoots are configured.",
      );
    }
    const insideAny = opts.allowedRoots.some((root) => {
      const realRoot = realpathWithNonExistentLeaf(root);
      return isPathInsideDir(realTarget, realRoot);
    });
    if (!insideAny) {
      throw new PathGuardError(
        "OUTSIDE_ALLOWED_ROOTS",
        "Path resolves outside the configured allowedRoots.",
      );
    }
  }

  // 4. Existence check AFTER all security boundaries (prevents filesystem existence oracle).
  if (opts.mustExist && !fs.existsSync(realTarget)) {
    throw new PathGuardError("NOT_FOUND", `Path does not exist: ${userPath}`);
  }

  return realTarget;
}
