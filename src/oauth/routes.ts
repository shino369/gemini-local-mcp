import fs from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { SecretsSchema, type SecretsConfig, type Settings } from "../config.js";
import type { AuditLogger } from "../security/auditLogger.js";
import {
  PayloadTooLargeError,
  SlidingWindowRateLimiter,
  applySecurityHeaders,
  readBodyLimited,
  sendJson,
} from "../security/httpGuard.js";
import {
  createCsrfToken,
  createOwnerCookieValue,
  isValidPkceVerifier,
  pkceS256,
  sha256Hex,
  timingSafeEqualStr,
  verifyCsrfToken,
  verifyOwnerCookieValue,
} from "./crypto.js";
import type { OAuthTokenStore } from "./store.js";

const OWNER_COOKIE_NAME = "mcp_owner";
const SCOPES = ["mcp:read", "mcp:write"] as const;
const ALLOWED_SCOPE_SET = new Set<string>(SCOPES);
const MAX_DCR_REDIRECT_URIS = 10;

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function parseCookies(req: IncomingMessage): Record<string, string> {
  const header = req.headers.cookie;
  if (!header) return {};
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    out[key] = val;
  }
  return out;
}

function decodeFormBasicComponent(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, "%20"));
  } catch {
    return raw;
  }
}

export function normalizeScopes(
  rawScope: string | null | undefined,
): string[] | null {
  const trimmed = (rawScope ?? "").trim();
  if (!trimmed) return [...SCOPES];
  const parts = trimmed.split(/\s+/).filter(Boolean);
  for (const s of parts) {
    if (!ALLOWED_SCOPE_SET.has(s)) return null;
  }
  return [...new Set(parts)];
}

export function isWellFormedRedirectUri(
  uri: string,
  allowLoopbackHttp = false,
): boolean {
  if (!uri || /[\s\\#\0\x00-\x1f\x7f]/.test(uri)) return false;
  // Reject percent-encoded dot segments or slashes (%2e, %2f, %5c) that bypass prefix checks.
  if (/%2e|%2f|%5c/i.test(uri)) return false;
  if (/(?:^|\/)\.\.?(?:\/|$)/.test(uri.replace(/^https?:\/\/[^/]+/i, "")))
    return false;

  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.pathname.split("/").includes("..")) return false;
  if (u.protocol === "https:" && u.hostname) return true;
  if (
    allowLoopbackHttp &&
    u.protocol === "http:" &&
    (u.hostname === "127.0.0.1" ||
      u.hostname === "localhost" ||
      u.hostname === "[::1]")
  ) {
    return true;
  }
  return false;
}

function matchRedirectPattern(uri: string, pattern: string): boolean {
  if (!pattern.endsWith("*")) {
    return uri === pattern;
  }
  const prefix = pattern.slice(0, -1);
  let u: URL;
  let p: URL;
  try {
    u = new URL(uri);
    p = new URL(prefix);
  } catch {
    return false;
  }
  if (u.protocol !== p.protocol) return false;
  if (u.hostname.toLowerCase() !== p.hostname.toLowerCase()) return false;
  if (u.port !== p.port) return false;
  return u.pathname.startsWith(p.pathname);
}

export function isAllowedRedirectUri(uri: string, settings: Settings): boolean {
  const allowLoopbackHttp = settings.oauth.exactRedirectUris.some(
    (e) =>
      e.startsWith("http://127.0.0.1") ||
      e.startsWith("http://localhost") ||
      e.startsWith("http://[::1]"),
  );
  if (!isWellFormedRedirectUri(uri, allowLoopbackHttp)) {
    return false;
  }
  if (settings.oauth.exactRedirectUris.length > 0) {
    return settings.oauth.exactRedirectUris.includes(uri);
  }
  return settings.oauth.allowedRedirectPatterns.some((pattern) =>
    matchRedirectPattern(uri, pattern),
  );
}

export function extractBearerToken(req: IncomingMessage): string | null {
  const raw = req.headers.authorization;
  if (!raw || typeof raw !== "string") return null;
  if (!raw.toLowerCase().startsWith("bearer ")) return null;
  const tok = raw.slice(7).trim();
  return tok.length > 0 ? tok : null;
}

export class OAuthGateway {
  private readonly settings: Settings;
  private secrets: SecretsConfig;
  private readonly secretsPath?: string;
  private secretsMtimeMs = -1;
  private secretsSize = -1;
  private readonly store: OAuthTokenStore;
  private readonly audit: AuditLogger;
  private readonly authFailLimiter: SlidingWindowRateLimiter;
  private readonly dcrLimiter: SlidingWindowRateLimiter;
  private readonly clientAuthFailLimiter: SlidingWindowRateLimiter;
  private readonly publicBase: string;
  private readonly resourceUrl: string;

  constructor(params: {
    settings: Settings;
    secrets: SecretsConfig;
    secretsPath?: string;
    store: OAuthTokenStore;
    audit: AuditLogger;
  }) {
    this.settings = params.settings;
    this.secrets = params.secrets;
    this.secretsPath = params.secretsPath;
    if (this.secretsPath) {
      try {
        const st = fs.statSync(this.secretsPath);
        this.secretsMtimeMs = st.mtimeMs;
        this.secretsSize = st.size;
      } catch {
        // Non-fatal in memory-only test fixtures.
      }
    }
    this.store = params.store;
    this.audit = params.audit;
    this.publicBase = `https://${this.settings.publicHost}`;
    this.resourceUrl = `${this.publicBase}/mcp`;
    this.authFailLimiter = new SlidingWindowRateLimiter(
      this.settings.oauth.authFailWindowSec,
      this.settings.oauth.authFailMax,
    );
    this.dcrLimiter = new SlidingWindowRateLimiter(
      this.settings.oauth.dcrWindowSec,
      this.settings.oauth.dcrMaxPerWindow,
    );
    this.clientAuthFailLimiter = new SlidingWindowRateLimiter(60, 60);
  }

  /**
   * Reload secrets.json if updated on disk (e.g. CLI `rotate-secrets`) so new credentials
   * take effect immediately without requiring manual restart.
   */
  private getSecrets(): SecretsConfig {
    if (this.secretsPath) {
      try {
        const st = fs.statSync(this.secretsPath);
        if (
          st.mtimeMs !== this.secretsMtimeMs ||
          st.size !== this.secretsSize
        ) {
          const parsed = SecretsSchema.parse(
            JSON.parse(fs.readFileSync(this.secretsPath, "utf8")) as unknown,
          );
          this.secrets = parsed;
          this.secretsMtimeMs = st.mtimeMs;
          this.secretsSize = st.size;
        }
      } catch {
        // Keep last valid secrets if file is mid-replace.
      }
    }
    return this.secrets;
  }

  private isValidResourceParam(resource: string): boolean {
    if (!resource) return true;
    const norm = resource.replace(/\/+$/, "");
    return norm === this.resourceUrl || norm === this.publicBase;
  }

  getResourceMetadataUrl(): string {
    return `${this.publicBase}/.well-known/oauth-protected-resource`;
  }

  getAuthorizationServerMetadataUrl(): string {
    return `${this.publicBase}/.well-known/oauth-authorization-server`;
  }

  authenticateMcpRequest(
    req: IncomingMessage,
  ): { ok: true; clientId: string; scopes: string[] } | { ok: false } {
    const token = extractBearerToken(req);
    if (!token) return { ok: false };
    const rec = this.store.verifyAccessToken(token);
    if (!rec || !this.lookupClient(rec.clientId)) return { ok: false };
    const scopes = normalizeScopes(rec.scope) ?? [...SCOPES];
    return { ok: true, clientId: rec.clientId, scopes };
  }

  sendUnauthorizedMcp(res: ServerResponse): void {
    sendJson(
      res,
      401,
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32001,
          message: `Missing or invalid Bearer token. Complete OAuth flow via ${this.getAuthorizationServerMetadataUrl()}`,
        },
      },
      {
        "WWW-Authenticate": `Bearer resource_metadata="${this.getResourceMetadataUrl()}"`,
      },
    );
  }

  async handleRoute(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
  ): Promise<boolean> {
    const pathname = parsedUrl.pathname;
    const method = (req.method ?? "GET").toUpperCase();

    if (pathname === "/healthz") {
      if (method !== "GET") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      applySecurityHeaders(res);
      res.writeHead(200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": "2",
      });
      res.end("ok");
      return true;
    }

    // Serve RFC 9728 metadata at both root well-known and §3.1 path-inserted /mcp path.
    if (
      pathname === "/.well-known/oauth-protected-resource" ||
      pathname === "/.well-known/oauth-protected-resource/mcp"
    ) {
      if (method !== "GET") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      sendJson(res, 200, {
        resource: this.resourceUrl,
        authorization_servers: [this.publicBase],
        scopes_supported: [...SCOPES],
        bearer_methods_supported: ["header"],
      });
      return true;
    }

    if (pathname === "/.well-known/oauth-authorization-server") {
      if (method !== "GET") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      const metadata: Record<string, unknown> = {
        issuer: this.publicBase,
        authorization_endpoint: `${this.publicBase}/oauth/authorize`,
        token_endpoint: `${this.publicBase}/oauth/token`,
        revocation_endpoint: `${this.publicBase}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        authorization_response_iss_parameter_supported: true,
        token_endpoint_auth_methods_supported: [
          "client_secret_basic",
          "client_secret_post",
        ],
        scopes_supported: [...SCOPES],
      };
      if (this.settings.oauth.allowDcr) {
        metadata.registration_endpoint = `${this.publicBase}/oauth/register`;
      }
      sendJson(res, 200, metadata);
      return true;
    }

    if (pathname === "/oauth/register") {
      if (!this.settings.oauth.allowDcr) {
        sendJson(res, 404, { error: "not_found" });
        return true;
      }
      if (method !== "POST") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      await this.handleDcr(req, res);
      return true;
    }

    if (pathname === "/oauth/authorize") {
      if (method === "GET") {
        this.handleAuthorizeGet(req, res, parsedUrl);
        return true;
      }
      if (method === "POST") {
        await this.handleAuthorizePost(req, res);
        return true;
      }
      sendJson(res, 405, { error: "method_not_allowed" });
      return true;
    }

    if (pathname === "/oauth/token") {
      if (method !== "POST") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      await this.handleTokenPost(req, res);
      return true;
    }

    if (pathname === "/oauth/revoke") {
      if (method !== "POST") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return true;
      }
      await this.handleRevokePost(req, res);
      return true;
    }

    return false;
  }

  private lookupClient(clientId: string): {
    kind: "static" | "dynamic";
    clientId: string;
    name: string;
    redirectUris?: string[];
  } | null {
    const secrets = this.getSecrets();
    if (timingSafeEqualStr(clientId, secrets.clientId)) {
      return {
        kind: "static",
        clientId: secrets.clientId,
        name: "Pre-registered Gemini Client",
      };
    }
    // Honor already-paired dynamic clients even after allowDcr is switched back to false.
    const dyn = this.store.getDynamicClient(clientId);
    if (dyn) {
      return {
        kind: "dynamic",
        clientId: dyn.clientId,
        name: dyn.clientName || "Dynamic Client",
        redirectUris: dyn.redirectUris,
      };
    }
    return null;
  }

  private authenticateClient(
    req: IncomingMessage,
    params: URLSearchParams,
  ): {
    ok: boolean;
    clientId: string;
    usedBasic: boolean;
  } {
    let clientId = params.get("client_id") ?? "";
    let clientSecret = params.get("client_secret") ?? "";
    let usedBasic = false;

    const auth = req.headers.authorization;
    if (auth && auth.toLowerCase().startsWith("basic ")) {
      usedBasic = true;
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString(
          "utf8",
        );
        const colon = decoded.indexOf(":");
        if (colon < 0) return { ok: false, clientId: "", usedBasic };
        clientId = decodeFormBasicComponent(decoded.slice(0, colon));
        clientSecret = decodeFormBasicComponent(decoded.slice(colon + 1));
      } catch {
        return { ok: false, clientId: "", usedBasic };
      }
    }

    if (!clientId || !clientSecret) {
      return { ok: false, clientId, usedBasic };
    }

    const secrets = this.getSecrets();
    if (timingSafeEqualStr(clientId, secrets.clientId)) {
      const valid = timingSafeEqualStr(
        sha256Hex(clientSecret),
        secrets.clientSecretHash,
      );
      return { ok: valid, clientId: secrets.clientId, usedBasic };
    }
    // Honor already-paired dynamic clients even after allowDcr is disabled post-pairing.
    const valid = this.store.verifyDynamicClientSecret(clientId, clientSecret);
    return { ok: valid, clientId, usedBasic };
  }

  private isTrustedOneClickRedirect(uri: string): boolean {
    try {
      const host = new URL(uri).hostname.toLowerCase();
      return this.settings.oauth.trustedOneClickHosts.some(
        (h) => h.toLowerCase() === host,
      );
    } catch {
      return false;
    }
  }

  private isRedirectValidForClient(
    client: { kind: "static" | "dynamic"; redirectUris?: string[] },
    redirectUri: string,
  ): boolean {
    if (!isAllowedRedirectUri(redirectUri, this.settings)) {
      return false;
    }
    if (client.kind === "dynamic") {
      return (client.redirectUris ?? []).includes(redirectUri);
    }
    return true;
  }

  private async handleDcr(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const rate = this.dcrLimiter.isLimited();
    if (rate.limited) {
      sendJson(
        res,
        429,
        { error: "too_many_requests" },
        { "Retry-After": String(rate.retryAfterSec) },
      );
      return;
    }
    this.dcrLimiter.record();

    let raw: Buffer;
    try {
      raw = await readBodyLimited(req, this.settings.limits.maxBodyBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(
          res,
          413,
          { error: "payload_too_large" },
          { Connection: "close" },
        );
        return;
      }
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    let body: Record<string, unknown>;
    try {
      body = JSON.parse(raw.toString("utf8") || "{}") as Record<
        string,
        unknown
      >;
    } catch {
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    const redirectUris = body.redirect_uris;
    if (
      !Array.isArray(redirectUris) ||
      redirectUris.length === 0 ||
      redirectUris.length > MAX_DCR_REDIRECT_URIS
    ) {
      sendJson(res, 400, { error: "invalid_redirect_uri" });
      return;
    }
    for (const u of redirectUris) {
      if (typeof u !== "string" || !isAllowedRedirectUri(u, this.settings)) {
        this.audit.log({
          category: "oauth",
          action: "dcr",
          decision: "deny",
          reason: "redirect_uri_not_allowed",
          details: { redirectUri: String(u) },
        });
        sendJson(res, 400, { error: "invalid_redirect_uri" });
        return;
      }
    }

    const requestedAuthMethod =
      body.token_endpoint_auth_method === "client_secret_basic"
        ? "client_secret_basic"
        : "client_secret_post";

    const created = this.store.registerDynamicClient({
      redirectUris: redirectUris as string[],
      clientName: typeof body.client_name === "string" ? body.client_name : "",
      maxClients: this.settings.oauth.maxDcrClients,
    });
    if (!created) {
      sendJson(res, 429, {
        error: "too_many_requests",
        error_description: "DCR client limit reached",
      });
      return;
    }

    this.audit.log({
      category: "oauth",
      action: "dcr",
      decision: "allow",
      clientId: created.clientId,
    });
    sendJson(res, 201, {
      client_id: created.clientId,
      client_secret: created.clientSecret,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: requestedAuthMethod,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      scope: SCOPES.join(" "),
    });
  }

  private handleAuthorizeGet(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
  ): void {
    const q = parsedUrl.searchParams;
    const responseType = q.get("response_type") ?? "";
    const clientId = q.get("client_id") ?? "";
    const redirectUri = q.get("redirect_uri") ?? "";
    const state = q.get("state") ?? "";
    const normalizedScopes = normalizeScopes(q.get("scope"));
    const codeChallenge = q.get("code_challenge") ?? "";
    const codeChallengeMethod = q.get("code_challenge_method") ?? "";
    const resource = q.get("resource") ?? "";

    if (responseType !== "code" || !clientId || !redirectUri || !state) {
      sendJson(res, 400, {
        error: "invalid_request",
        error_description:
          "response_type=code, client_id, redirect_uri, and state are required.",
      });
      return;
    }
    if (!normalizedScopes) {
      sendJson(res, 400, { error: "invalid_scope" });
      return;
    }
    if (!this.isValidResourceParam(resource)) {
      sendJson(res, 400, {
        error: "invalid_target",
        error_description: "Invalid resource indicator.",
      });
      return;
    }

    const client = this.lookupClient(clientId);
    if (!client) {
      sendJson(res, 400, {
        error: "invalid_client",
        error_description: "Unknown client_id.",
      });
      return;
    }
    if (!this.isRedirectValidForClient(client, redirectUri)) {
      this.audit.log({
        category: "oauth",
        action: "authorize_get",
        decision: "deny",
        reason: "invalid_redirect_uri",
        clientId,
        details: { redirectUri },
      });
      sendJson(res, 400, { error: "invalid_redirect_uri" });
      return;
    }

    if (this.settings.oauth.requirePkce) {
      if (!codeChallenge || codeChallengeMethod !== "S256") {
        sendJson(res, 400, {
          error: "invalid_request",
          error_description:
            "PKCE with code_challenge_method=S256 is required.",
        });
        return;
      }
    } else if (codeChallenge && codeChallengeMethod !== "S256") {
      sendJson(res, 400, {
        error: "invalid_request",
        error_description: "Only S256 PKCE is supported.",
      });
      return;
    }

    const secrets = this.getSecrets();
    const scope = normalizedScopes.join(" ");
    const cookies = parseCookies(req);
    const validCookie = verifyOwnerCookieValue(
      cookies[OWNER_COOKIE_NAME],
      secrets.cookieSecret,
    );
    const trusted = this.isTrustedOneClickRedirect(redirectUri);
    const redirectHost = new URL(redirectUri).hostname;
    const csrf = createCsrfToken(
      secrets.cookieSecret,
      validCookie,
      clientId,
      redirectUri,
    );

    const authSection =
      validCookie && trusted
        ? `<p>Owner session active. Click approve to authorize.</p>`
        : `<p>Enter your <code>owner_code</code> to approve this connection:</p>
           <p><input type="password" name="owner_code" autocomplete="off" required style="width:100%;padding:8px;box-sizing:border-box"></p>`;

    const warningBanner = trusted
      ? ""
      : `<p style="border:2px solid #c00;padding:8px;color:#900">Warning: redirect host <b>${escapeHtml(redirectHost)}</b> is not in trustedOneClickHosts. Verify before approving.</p>`;

    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Approve MCP Access</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;line-height:1.5">
<h2>Approve Gemini Local MCP Access</h2>
<p>Client: <b>${escapeHtml(client.name)}</b> (<code>${escapeHtml(client.clientId)}</code>)</p>
<p>Profile: <code>${escapeHtml(this.settings.profile)}</code> · Scope: <code>${escapeHtml(scope)}</code></p>
<p style="word-break:break-all">Redirect host: <b>${escapeHtml(redirectHost)}</b><br><small><code>${escapeHtml(redirectUri)}</code></small></p>
${warningBanner}
<form method="post" action="/oauth/authorize">
${authSection}
<input type="hidden" name="csrf_token" value="${escapeHtml(csrf)}">
<input type="hidden" name="client_id" value="${escapeHtml(clientId)}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
<input type="hidden" name="state" value="${escapeHtml(state)}">
<input type="hidden" name="scope" value="${escapeHtml(scope)}">
<input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}">
<input type="hidden" name="code_challenge_method" value="${escapeHtml(codeChallengeMethod || "S256")}">
<input type="hidden" name="resource" value="${escapeHtml(resource)}">
<p><button type="submit" style="padding:10px 24px;cursor:pointer">Approve</button></p>
</form></body></html>`;

    const payload = Buffer.from(html, "utf8");
    const redirectOrigin = new URL(redirectUri).origin;
    const formActionOrigins = [
      ...new Set(["'self'", redirectOrigin, "https://gemini.google.com"]),
    ].join(" ");
    applySecurityHeaders(res);
    // Use same-origin instead of no-referrer on the HTML approval page:
    // browsers send `Origin: null` on same-origin <form method="post"> when the
    // document has `Referrer-Policy: no-referrer`, which would fail our Origin guard.
    // `same-origin` still strips Referer on cross-origin redirects to Google.
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'unsafe-inline'; form-action ${formActionOrigins}; base-uri 'none'; frame-ancestors 'none'`,
    );
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Content-Length", String(payload.length));
    res.writeHead(200);
    res.end(payload);
  }

  private async handleAuthorizePost(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    let raw: Buffer;
    try {
      raw = await readBodyLimited(req, this.settings.limits.maxBodyBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(
          res,
          413,
          { error: "payload_too_large" },
          { Connection: "close" },
        );
        return;
      }
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    const form = new URLSearchParams(raw.toString("utf8"));
    const clientId = form.get("client_id") ?? "";
    const redirectUri = form.get("redirect_uri") ?? "";
    const state = form.get("state") ?? "";
    const normalizedScopes = normalizeScopes(form.get("scope"));
    const codeChallenge = form.get("code_challenge") ?? "";
    const codeChallengeMethod = form.get("code_challenge_method") ?? "";
    const resource = form.get("resource") ?? "";
    const csrfToken = form.get("csrf_token") ?? "";
    const ownerCode = form.get("owner_code") ?? "";

    if (!clientId || !redirectUri || !state) {
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }
    if (!normalizedScopes) {
      sendJson(res, 400, { error: "invalid_scope" });
      return;
    }
    if (!this.isValidResourceParam(resource)) {
      sendJson(res, 400, { error: "invalid_target" });
      return;
    }

    const client = this.lookupClient(clientId);
    if (!client || !this.isRedirectValidForClient(client, redirectUri)) {
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    const secrets = this.getSecrets();
    const cookies = parseCookies(req);
    const validCookie = verifyOwnerCookieValue(
      cookies[OWNER_COOKIE_NAME],
      secrets.cookieSecret,
    );

    if (
      !verifyCsrfToken(
        csrfToken,
        secrets.cookieSecret,
        validCookie,
        clientId,
        redirectUri,
      )
    ) {
      this.audit.log({
        category: "oauth",
        action: "authorize_post",
        decision: "deny",
        reason: "invalid_csrf",
        clientId,
      });
      sendJson(res, 403, { error: "invalid_csrf" });
      return;
    }

    const oneClick =
      Boolean(validCookie) && this.isTrustedOneClickRedirect(redirectUri);
    if (!oneClick) {
      const rate = this.authFailLimiter.isLimited();
      if (rate.limited) {
        this.audit.log({
          category: "oauth",
          action: "authorize_post",
          decision: "deny",
          reason: "rate_limited",
          clientId,
        });
        sendJson(
          res,
          429,
          { error: "too_many_requests" },
          { "Retry-After": String(rate.retryAfterSec) },
        );
        return;
      }

      const codeValid =
        ownerCode.length > 0 &&
        timingSafeEqualStr(sha256Hex(ownerCode), secrets.ownerCodeHash);
      if (!codeValid) {
        this.authFailLimiter.record();
        this.audit.log({
          category: "oauth",
          action: "authorize_post",
          decision: "deny",
          reason: "invalid_owner_code",
          clientId,
        });
        sendJson(res, 403, { error: "access_denied" });
        return;
      }
      this.authFailLimiter.clear();
    }

    if (this.settings.oauth.requirePkce) {
      if (!codeChallenge || codeChallengeMethod !== "S256") {
        sendJson(res, 400, {
          error: "invalid_request",
          error_description: "PKCE S256 required.",
        });
        return;
      }
    } else if (codeChallenge && codeChallengeMethod !== "S256") {
      sendJson(res, 400, {
        error: "invalid_request",
        error_description: "Only S256 PKCE supported.",
      });
      return;
    }

    const code = this.store.issueAuthCode(
      {
        clientId: client.clientId,
        redirectUri,
        codeChallenge: codeChallenge || null,
        codeChallengeMethod: codeChallenge ? "S256" : null,
        scope: normalizedScopes.join(" "),
        resource,
      },
      this.settings.oauth.authCodeTtlSec,
    );

    this.audit.log({
      category: "oauth",
      action: "authorize_post",
      decision: "allow",
      clientId: client.clientId,
      details: {
        via: oneClick ? "cookie" : "owner_code",
        redirectHost: new URL(redirectUri).hostname,
      },
    });

    const dest = new URL(redirectUri);
    dest.searchParams.set("code", code);
    dest.searchParams.set("state", state);
    dest.searchParams.set("iss", this.publicBase);

    const reqHost = (req.headers.host ?? "").toLowerCase();
    const pubHostLower = this.settings.publicHost.toLowerCase();
    const isSecure =
      reqHost === pubHostLower ||
      reqHost === `${pubHostLower}:443` ||
      req.headers["x-forwarded-proto"] === "https";
    const cookieVal = createOwnerCookieValue(
      secrets.cookieSecret,
      this.settings.oauth.ownerCookieTtlSec,
    );
    const cookieAttrs = [
      `${OWNER_COOKIE_NAME}=${cookieVal}`,
      `Max-Age=${this.settings.oauth.ownerCookieTtlSec}`,
      "Path=/oauth",
      "HttpOnly",
      ...(isSecure ? ["Secure"] : []),
      "SameSite=Lax",
    ].join("; ");

    applySecurityHeaders(res);
    res.setHeader("Location", dest.toString());
    res.setHeader("Set-Cookie", cookieAttrs);
    res.setHeader("Content-Length", "0");
    res.writeHead(302);
    res.end();
  }

  private async readFormOrJsonParams(
    req: IncomingMessage,
  ): Promise<URLSearchParams | null> {
    const raw = await readBodyLimited(req, this.settings.limits.maxBodyBytes);
    const ctype =
      (req.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase() ??
      "";
    if (ctype === "application/json") {
      try {
        const parsed = JSON.parse(raw.toString("utf8") || "{}") as Record<
          string,
          unknown
        >;
        const out = new URLSearchParams();
        for (const [k, v] of Object.entries(parsed)) {
          if (v !== undefined && v !== null) out.set(k, String(v));
        }
        return out;
      } catch {
        return null;
      }
    }
    return new URLSearchParams(raw.toString("utf8"));
  }

  private rejectUnauthenticatedClient(
    res: ServerResponse,
    action: "token" | "revoke",
    auth: { clientId: string; usedBasic: boolean },
  ): void {
    const rate = this.clientAuthFailLimiter.isLimited();
    if (rate.limited) {
      this.audit.log({
        category: "oauth",
        action,
        decision: "deny",
        reason: "rate_limited",
        clientId: auth.clientId || undefined,
      });
      sendJson(
        res,
        429,
        { error: "too_many_requests" },
        { "Retry-After": String(rate.retryAfterSec) },
      );
      return;
    }
    this.clientAuthFailLimiter.record();
    this.audit.log({
      category: "oauth",
      action,
      decision: "deny",
      reason: "invalid_client",
      clientId: auth.clientId || undefined,
    });
    sendJson(
      res,
      401,
      { error: "invalid_client" },
      auth.usedBasic
        ? { "WWW-Authenticate": 'Basic realm="gemini-local-mcp"' }
        : undefined,
    );
  }

  private async handleTokenPost(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    let params: URLSearchParams | null;
    try {
      params = await this.readFormOrJsonParams(req);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(
          res,
          413,
          { error: "payload_too_large" },
          { Connection: "close" },
        );
        return;
      }
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }
    if (!params) {
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    const grantType = params.get("grant_type") ?? "";
    const auth = this.authenticateClient(req, params);
    if (!auth.ok) {
      this.rejectUnauthenticatedClient(res, "token", auth);
      return;
    }

    const resource = params.get("resource") ?? "";
    if (!this.isValidResourceParam(resource)) {
      sendJson(res, 400, { error: "invalid_target" });
      return;
    }

    if (grantType === "authorization_code") {
      const code = params.get("code") ?? "";
      const redirectUri = params.get("redirect_uri") ?? "";
      const verifier = params.get("code_verifier") ?? "";
      if (!code || !redirectUri) {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }

      const rec = this.store.consumeAuthCode(code);
      if (!rec) {
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }
      if (rec.clientId !== auth.clientId || rec.redirectUri !== redirectUri) {
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }
      if (rec.resource && resource && rec.resource !== resource) {
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }

      if (rec.codeChallenge || this.settings.oauth.requirePkce) {
        if (!rec.codeChallenge || !verifier || !isValidPkceVerifier(verifier)) {
          sendJson(res, 400, {
            error: "invalid_grant",
            error_description: "PKCE verification failed.",
          });
          return;
        }
        const computed = pkceS256(verifier);
        if (!timingSafeEqualStr(computed, rec.codeChallenge)) {
          sendJson(res, 400, {
            error: "invalid_grant",
            error_description: "PKCE mismatch.",
          });
          return;
        }
      }

      const issued = this.store.issueTokenPair({
        clientId: auth.clientId,
        scope: rec.scope || SCOPES.join(" "),
        accessTtlSec: this.settings.oauth.accessTokenTtlSec,
        refreshTtlSec: this.settings.oauth.refreshTokenTtlSec,
      });

      this.audit.log({
        category: "oauth",
        action: "token_code_exchange",
        decision: "allow",
        clientId: auth.clientId,
      });
      sendJson(res, 200, {
        access_token: issued.accessToken,
        token_type: "Bearer",
        expires_in: issued.expiresIn,
        refresh_token: issued.refreshToken,
        scope: issued.scope,
      });
      return;
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token") ?? "";
      if (!refreshToken) {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }

      const rotated = this.store.rotateRefreshToken({
        refreshToken,
        clientId: auth.clientId,
        accessTtlSec: this.settings.oauth.accessTokenTtlSec,
        refreshTtlSec: this.settings.oauth.refreshTokenTtlSec,
        graceSec: this.settings.oauth.refreshRotationGraceSec,
      });
      if (!rotated.ok) {
        this.audit.log({
          category: "oauth",
          action: "token_refresh",
          decision: "deny",
          reason: rotated.reason,
          clientId: auth.clientId,
        });
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }

      this.audit.log({
        category: "oauth",
        action: "token_refresh",
        decision: "allow",
        clientId: auth.clientId,
      });
      sendJson(res, 200, {
        access_token: rotated.result.accessToken,
        token_type: "Bearer",
        expires_in: rotated.result.expiresIn,
        refresh_token: rotated.result.refreshToken,
        scope: rotated.result.scope,
      });
      return;
    }

    sendJson(res, 400, { error: "unsupported_grant_type" });
  }

  private async handleRevokePost(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    let params: URLSearchParams | null;
    try {
      params = await this.readFormOrJsonParams(req);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(
          res,
          413,
          { error: "payload_too_large" },
          { Connection: "close" },
        );
        return;
      }
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }
    if (!params) {
      sendJson(res, 400, { error: "invalid_request" });
      return;
    }

    const auth = this.authenticateClient(req, params);
    if (!auth.ok) {
      this.rejectUnauthenticatedClient(res, "revoke", auth);
      return;
    }

    const token = params.get("token") ?? "";
    if (token) {
      this.store.revokeToken(token, auth.clientId);
      this.audit.log({
        category: "oauth",
        action: "revoke",
        decision: "allow",
        clientId: auth.clientId,
      });
    }
    // RFC 7009: always return 200 even if token was unknown/already revoked.
    sendJson(res, 200, { revoked: true });
  }
}
