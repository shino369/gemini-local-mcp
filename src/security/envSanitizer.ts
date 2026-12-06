const ALLOWED_ENV_KEYS = new Set([
  "PATH",
  "PATHEXT",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "PROGRAMFILES",
  "PROGRAMFILES(X86)",
  "PROGRAMDATA",
  "COMMONPROGRAMFILES",
  "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE",
  "OS",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "COLORTERM",
  "NODE_ENV",
  "PNPM_HOME",
  "GIT_EXEC_PATH",
]);

const BLOCKED_ENV_PATTERN =
  /(SECRET|TOKEN|PASSWORD|PASSWD|KEY|CREDENTIAL|COOKIE|AUTH|OPENAI|ANTHROPIC|GEMINI|GOOGLE_API|AWS_|AZURE_|GCP_|GITHUB_|GH_|MCP_|OWNER_CODE)/i;

/**
 * Build a minimal, secret-free environment dictionary for child processes.
 * Prevents server secrets or host API keys from leaking through Shell / RunTask.
 */
export function buildSanitizedEnv(
  sourceEnv: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    if (BLOCKED_ENV_PATTERN.test(upper)) continue;
    if (!ALLOWED_ENV_KEYS.has(upper)) continue;
    out[key] = value;
  }
  // Force UTF-8 friendly output on Windows & cross-platform CLIs.
  out.PYTHONUTF8 = "1";
  out.NO_COLOR = "1";
  return out;
}
