import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Settings } from "../config.js";
import type { AuditLogger } from "../security/auditLogger.js";
import {
  PayloadTooLargeError,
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
 * Creating a fresh server+transport per request ensures:
 *   1) Zero session state lost across server restarts (Gemini stays connected cleanly).
 *   2) Zero unbounded session memory leaks.
 *   3) Every request passes through Bearer verification before reaching this handler.
 */
export async function handleAuthenticatedMcpRequest(
  req: IncomingMessage,
  res: ServerResponse,
  clientId: string,
  opts: McpHttpHandlerOptions,
): Promise<void> {
  const method = (req.method ?? "GET").toUpperCase();
  if (method !== "POST" && method !== "GET" && method !== "DELETE") {
    sendJson(res, 405, { error: "method_not_allowed" });
    return;
  }

  let parsedBody: unknown = undefined;
  if (method === "POST") {
    let raw: Buffer;
    try {
      raw = await readBodyLimited(req, opts.settings.limits.maxBodyBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: "payload_too_large" });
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

  const server = new McpServer(
    { name: "gemini-local-mcp", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );
  registerMcpTools({
    server,
    permCtx: opts.permCtx,
    audit: opts.audit,
    clientId,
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
