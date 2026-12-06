import fs from "node:fs";
import path from "node:path";

const SENSITIVE_KEY_RE =
  /(secret|token|password|owner_code|ownerCode|authorization|cookie|verifier|api_?key|credential)/i;
const SENSITIVE_VALUE_RE =
  /(?:(?:bearer|basic)\s+\S+|(?:mcp_(?:at|rt|code|sec)|sec|own|ck)_[A-Za-z0-9_-]{8,})/gi;
const MAX_AUDIT_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB rotation threshold

export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[MAX_DEPTH]";
  if (typeof value === "string") {
    const masked = value.replace(SENSITIVE_VALUE_RE, "[REDACTED]");
    return masked.length > 500
      ? `${masked.slice(0, 500)}...[truncated]`
      : masked;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => redactValue(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

export interface AuditEvent {
  category: "oauth" | "http" | "mcp" | "tool" | "system";
  action: string;
  decision?: "allow" | "deny" | "error";
  reason?: string;
  clientId?: string;
  details?: Record<string, unknown>;
}

export class AuditLogger {
  private readonly logPath: string | null;

  constructor(logPath: string | null) {
    this.logPath = logPath;
    if (this.logPath) {
      fs.mkdirSync(path.dirname(this.logPath), {
        recursive: true,
        mode: 0o700,
      });
    }
  }

  private rotateIfOversized(): void {
    if (!this.logPath) return;
    try {
      const stat = fs.statSync(this.logPath);
      if (stat.size >= MAX_AUDIT_FILE_BYTES) {
        fs.renameSync(this.logPath, `${this.logPath}.1`);
      }
    } catch {
      // File may not exist yet or rotate failed transiently.
    }
  }

  log(event: AuditEvent): void {
    const entry = {
      ts: new Date().toISOString(),
      category: event.category,
      action: event.action,
      ...(event.decision ? { decision: event.decision } : {}),
      ...(event.reason ? { reason: redactValue(event.reason) } : {}),
      ...(event.clientId ? { clientId: event.clientId } : {}),
      ...(event.details ? { details: redactValue(event.details) } : {}),
    };
    const line = `${JSON.stringify(entry)}\n`;
    if (this.logPath) {
      try {
        this.rotateIfOversized();
        fs.appendFileSync(this.logPath, line, {
          encoding: "utf8",
          mode: 0o600,
        });
      } catch {
        // Avoid crashing request flow on transient log write failure.
      }
    }
  }
}
