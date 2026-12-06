import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Settings } from "../config.js";
import type { AuditLogger } from "../security/auditLogger.js";
import {
  PayloadTooLargeError,
  applySecurityHeaders,
  readBodyLimited,
  sendJson,
} from "../security/httpGuard.js";
import type { PermissionContext } from "../security/permissions.js";
import { registerMcpTools } from "./tools.js";

export interface McpHttpHandlerOptions {
  settings: Settings;
  permCtx: PermissionContext;
  audit: AuditLogger;
}

/**
 * Stateless Streamable HTTP MCP handler.
 * - Rejects GET /mcp with 405 Method Not Allowed per MCP Streamable HTTP stateless spec
 *   (prevents dead-end SSE streams and graceful-shutdown hangs).
 * - Enforces Bearer token + granted scopes on every POST / DELETE request.
 */
export async function handleAuthenticatedMcpRequest(
  req: IncomingMessage,
  res: ServerResponse,
  auth: { clientId: string; scopes: string[] },
  opts: McpHttpHandlerOptions,
): Promise<void> {
  const method = (req.method ?? "GET").toUpperCase();
  if (method === "GET") {
    sendJson(
      res,
      405,
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32000,
          message:
            "Method Not Allowed: standalone SSE stream is disabled in stateless mode.",
        },
      },
      { Allow: "POST, DELETE" },
    );
    return;
  }
  if (method !== "POST" && method !== "DELETE") {
    sendJson(
      res,
      405,
      { error: "method_not_allowed" },
      { Allow: "POST, DELETE" },
    );
    return;
  }

  let parsedBody: unknown = undefined;
  if (method === "POST") {
    let raw: Buffer;
    try {
      raw = await readBodyLimited(req, opts.settings.limits.maxBodyBytes);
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

    if (raw.length > 0) {
      try {
        parsedBody = JSON.parse(raw.toString("utf8"));
      } catch {
        sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        });
        return;
      }
    }
  }

  applySecurityHeaders(res);

  const server = new McpServer(
    { name: "gemini-local-mcp", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );
  registerMcpTools({
    server,
    permCtx: {
      ...opts.permCtx,
      grantedScopes: auth.scopes,
    },
    audit: opts.audit,
    clientId: auth.clientId,
  });

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  res.on("close", () => {
    void transport.close();
    void server.close();
  });

  await server.connect(transport);
  await transport.handleRequest(req, res, parsedBody);
}
