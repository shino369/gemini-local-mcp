import http from "node:http";
import type { LoadedRuntimeConfig } from "./config.js";
import { handleAuthenticatedMcpRequest } from "./mcp/server.js";
import { OAuthGateway } from "./oauth/routes.js";
import { OAuthTokenStore } from "./oauth/store.js";
import { AuditLogger } from "./security/auditLogger.js";
import {
  buildHttpGuardConfig,
  enforceHostAndOrigin,
  sendJson,
} from "./security/httpGuard.js";
import type { PermissionContext } from "./security/permissions.js";

export interface RunningMcpServer {
  server: http.Server;
  host: string;
  port: number;
  store: OAuthTokenStore;
  close: () => Promise<void>;
}

export function createGeminiLocalMcpServer(
  cfg: LoadedRuntimeConfig,
  extraProtectedDirs: string[] = [],
): {
  server: http.Server;
  store: OAuthTokenStore;
  audit: AuditLogger;
} {
  const audit = new AuditLogger(cfg.auditLogPath);
  const store = new OAuthTokenStore(cfg.storePath);
  const oauth = new OAuthGateway({
    settings: cfg.settings,
    secrets: cfg.secrets,
    secretsPath: cfg.secretsPath,
    store,
    audit,
  });
  const permCtx: PermissionContext = {
    settings: cfg.settings,
    dataDir: cfg.dataDir,
    protectedDirs: extraProtectedDirs,
  };

  let guardCfg = buildHttpGuardConfig({
    publicHost: cfg.settings.publicHost,
    listenHost: cfg.settings.listenHost,
    listenPort: cfg.settings.listenPort,
    maxBodyBytes: cfg.settings.limits.maxBodyBytes,
  });

  const server = http.createServer(async (req, res) => {
    try {
      const addr = server.address();
      if (
        addr &&
        typeof addr === "object" &&
        addr.port !== cfg.settings.listenPort
      ) {
        guardCfg = buildHttpGuardConfig({
          publicHost: cfg.settings.publicHost,
          listenHost: cfg.settings.listenHost,
          listenPort: addr.port,
          maxBodyBytes: cfg.settings.limits.maxBodyBytes,
        });
      }

      if (!enforceHostAndOrigin(req, res, guardCfg)) {
        audit.log({
          category: "http",
          action: "host_origin_guard",
          decision: "deny",
          details: {
            host: req.headers.host,
            origin: req.headers.origin,
            path: req.url,
          },
        });
        return;
      }

      const method = (req.method ?? "GET").toUpperCase();
      const parsedUrl = new URL(
        req.url ?? "/",
        `http://${req.headers.host ?? "127.0.0.1"}`,
      );

      // CORS preflight: only allow configured origins (already checked by enforceHostAndOrigin).
      if (method === "OPTIONS") {
        if (parsedUrl.pathname !== "/oauth/authorize" && req.headers.origin) {
          res.setHeader(
            "Access-Control-Allow-Methods",
            "GET, POST, DELETE, OPTIONS",
          );
          res.setHeader(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
          );
          res.setHeader(
            "Access-Control-Expose-Headers",
            "WWW-Authenticate, Mcp-Session-Id",
          );
        }
        res.setHeader("Content-Length", "0");
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.headers.origin) {
        res.setHeader(
          "Access-Control-Expose-Headers",
          "WWW-Authenticate, Mcp-Session-Id",
        );
      }

      // 1. OAuth 2.1 & health endpoints
      const handled = await oauth.handleRoute(req, res, parsedUrl);
      if (handled) return;

      // 2. MCP Streamable HTTP endpoint (Bearer required on EVERY request & method)
      if (parsedUrl.pathname === "/mcp") {
        const auth = oauth.authenticateMcpRequest(req);
        if (!auth.ok) {
          audit.log({
            category: "mcp",
            action: "auth",
            decision: "deny",
            details: { method },
          });
          oauth.sendUnauthorizedMcp(res);
          return;
        }
        await handleAuthenticatedMcpRequest(
          req,
          res,
          { clientId: auth.clientId, scopes: auth.scopes },
          {
            settings: cfg.settings,
            permCtx,
            audit,
          },
        );
        return;
      }

      sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      audit.log({
        category: "system",
        action: "unhandled_error",
        decision: "error",
        reason: (err as Error).message,
      });
      if (!res.headersSent) {
        sendJson(res, 500, { error: "internal_server_error" });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  server.requestTimeout = cfg.settings.limits.requestTimeoutMs;
  server.headersTimeout = Math.min(
    15_000,
    cfg.settings.limits.requestTimeoutMs,
  );

  return { server, store, audit };
}

export async function startGeminiLocalMcpServer(
  cfg: LoadedRuntimeConfig,
  extraProtectedDirs: string[] = [],
): Promise<RunningMcpServer> {
  const { server, store, audit } = createGeminiLocalMcpServer(
    cfg,
    extraProtectedDirs,
  );

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(cfg.settings.listenPort, cfg.settings.listenHost, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort =
    addr && typeof addr === "object" ? addr.port : cfg.settings.listenPort;
  audit.log({
    category: "system",
    action: "server_started",
    decision: "allow",
    details: {
      host: cfg.settings.listenHost,
      port: actualPort,
      publicHost: cfg.settings.publicHost,
      profile: cfg.settings.profile,
      allowDcr: cfg.settings.oauth.allowDcr,
    },
  });

  return {
    server,
    host: cfg.settings.listenHost,
    port: actualPort,
    store,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeIdleConnections();
        const forceTimer = setTimeout(() => {
          server.closeAllConnections();
        }, 1500);
        forceTimer.unref();
        server.close((err) => {
          clearTimeout(forceTimer);
          if (err) reject(err);
          else resolve();
        });
      }),
  };
}
