import type { IncomingMessage, ServerResponse } from "node:http";

export interface HttpGuardConfig {
  allowedHosts: Set<string>;
  allowedOrigins: Set<string>;
  maxBodyBytes: number;
}

export function buildHttpGuardConfig(params: {
  publicHost: string;
  listenHost: string;
  listenPort: number;
  maxBodyBytes: number;
  extraAllowedOrigins?: string[];
}): HttpGuardConfig {
  const pubHost = params.publicHost.trim().toLowerCase();
  const allowedHosts = new Set<string>([
    pubHost,
    `127.0.0.1:${params.listenPort}`,
    `localhost:${params.listenPort}`,
    `[::1]:${params.listenPort}`,
  ]);
  if (!pubHost.includes(":")) {
    allowedHosts.add(`${pubHost}:443`);
  }
  if (
    params.listenHost &&
    !allowedHosts.has(`${params.listenHost}:${params.listenPort}`)
  ) {
    allowedHosts.add(`${params.listenHost.toLowerCase()}:${params.listenPort}`);
  }

  const allowedOrigins = new Set<string>([
    `https://${pubHost}`,
    `http://127.0.0.1:${params.listenPort}`,
    `http://localhost:${params.listenPort}`,
    "https://gemini.google.com",
    ...(params.extraAllowedOrigins ?? []).map((o) => o.trim().toLowerCase()),
  ]);

  return {
    allowedHosts,
    allowedOrigins,
    maxBodyBytes: params.maxBodyBytes,
  };
}

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
}

export function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  applySecurityHeaders(res);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(payload.length));
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.writeHead(status);
  res.end(payload);
}

/**
 * Enforce strict Host & Origin allowlists to defeat DNS Rebinding and cross-origin attacks.
 * Note: Includes our own public/local origin so browser POSTs to /oauth/authorize succeed.
 * Never returns Access-Control-Allow-Origin: *.
 */
export function enforceHostAndOrigin(
  req: IncomingMessage,
  res: ServerResponse,
  cfg: HttpGuardConfig,
): boolean {
  const host = (req.headers.host ?? "").trim().toLowerCase();
  if (!host || !cfg.allowedHosts.has(host)) {
    sendJson(res, 403, { error: "forbidden_host" });
    return false;
  }

  const rawOrigin = req.headers.origin;
  const origin = (Array.isArray(rawOrigin) ? rawOrigin[0] : (rawOrigin ?? ""))
    .trim()
    .toLowerCase();
  if (origin) {
    if (!cfg.allowedOrigins.has(origin)) {
      sendJson(res, 403, { error: "forbidden_origin" });
      return false;
    }
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }

  return true;
}

export class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeded limit of ${maxBytes} bytes.`);
    this.name = "PayloadTooLargeError";
  }
}

export async function readBodyLimited(
  req: IncomingMessage,
  maxBytes: number,
): Promise<Buffer> {
  const clHeader = req.headers["content-length"];
  if (clHeader !== undefined) {
    const cl = Number(Array.isArray(clHeader) ? clHeader[0] : clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk as Uint8Array | string);
    total += buf.length;
    if (total > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

/**
 * Monotonic-clock sliding window rate limiter (immune to wall-clock jumps).
 */
export class SlidingWindowRateLimiter {
  private readonly timestamps: number[] = [];
  private readonly windowMs: number;
  private readonly maxHits: number;

  constructor(windowSec: number, maxHits: number) {
    this.windowMs = windowSec * 1000;
    this.maxHits = maxHits;
  }

  private prune(now: number): void {
    const cutoff = now - this.windowMs;
    while (this.timestamps.length > 0 && this.timestamps[0]! < cutoff) {
      this.timestamps.shift();
    }
  }

  isLimited(): { limited: boolean; retryAfterSec: number } {
    const now = performance.now();
    this.prune(now);
    if (this.timestamps.length >= this.maxHits) {
      const oldest = this.timestamps[0]!;
      const retryAfterSec = Math.max(
        1,
        Math.ceil((oldest + this.windowMs - now) / 1000),
      );
      return { limited: true, retryAfterSec };
    }
    return { limited: false, retryAfterSec: 0 };
  }

  record(): void {
    const now = performance.now();
    this.prune(now);
    this.timestamps.push(now);
  }

  clear(): void {
    this.timestamps.length = 0;
  }
}
