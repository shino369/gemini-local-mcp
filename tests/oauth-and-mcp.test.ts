import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createDefaultSettings,
  type LoadedRuntimeConfig,
  type SecretsConfig,
  type SecurityProfile,
} from "../src/config.js";
import { pkceS256, sha256Hex } from "../src/oauth/crypto.js";
import {
  startGeminiLocalMcpServer,
  type RunningMcpServer,
} from "../src/server.js";

interface TestFixture {
  workspaceDir: string;
  dataDir: string;
  running: RunningMcpServer;
  baseUrl: string;
  publicHost: string;
  clientId: string;
  clientSecret: string;
  ownerCode: string;
  cfg: LoadedRuntimeConfig;
}

const activeFixtures: TestFixture[] = [];

async function setupFixture(opts?: {
  profile?: SecurityProfile;
  allowDcr?: boolean;
  refreshRotationGraceSec?: number;
  shellEnabled?: boolean;
}): Promise<TestFixture> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "glm-e2e-"));
  const workspaceDir = path.join(root, "workspace");
  const dataDir = path.join(root, "data");
  fs.mkdirSync(workspaceDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });

  fs.writeFileSync(
    path.join(workspaceDir, "hello.txt"),
    "line1\nhello gemini\nline3\n",
    "utf8",
  );
  fs.writeFileSync(
    path.join(workspaceDir, ".env"),
    "TOP_SECRET=do-not-read\n",
    "utf8",
  );

  const publicHost = "test-pc.tail1234.ts.net";
  const clientId = "gemini_mcp_testclient";
  const clientSecret = "sec_test_super_secret_value_1234567890";
  const ownerCode = "own_test_owner_code_9876543210";
  const cookieSecret = "ck_test_hmac_cookie_secret_key_0123456789abcdef";

  const settings = createDefaultSettings({
    publicHost,
    allowedRoots: [workspaceDir],
    profile: opts?.profile ?? "workspace",
    listenPort: 0,
  });
  settings.oauth.allowDcr = opts?.allowDcr ?? false;
  if (opts?.refreshRotationGraceSec !== undefined) {
    settings.oauth.refreshRotationGraceSec = opts.refreshRotationGraceSec;
  }
  if (opts?.shellEnabled !== undefined) {
    settings.shell.enabled = opts.shellEnabled;
  }

  const secrets: SecretsConfig = {
    clientId,
    clientSecretHash: sha256Hex(clientSecret),
    ownerCodeHash: sha256Hex(ownerCode),
    cookieSecret,
    createdAt: new Date().toISOString(),
  };

  const cfg: LoadedRuntimeConfig = {
    dataDir,
    settingsPath: path.join(dataDir, "settings.json"),
    secretsPath: path.join(dataDir, "secrets.json"),
    storePath: path.join(dataDir, "store.json"),
    auditLogPath: path.join(dataDir, "audit.jsonl"),
    settings,
    secrets,
  };
  fs.writeFileSync(cfg.settingsPath, JSON.stringify(settings, null, 2), "utf8");
  fs.writeFileSync(cfg.secretsPath, JSON.stringify(secrets, null, 2), "utf8");

  const running = await startGeminiLocalMcpServer(cfg);
  const fixture: TestFixture = {
    workspaceDir,
    dataDir,
    running,
    baseUrl: `http://127.0.0.1:${running.port}`,
    publicHost,
    clientId,
    clientSecret,
    ownerCode,
    cfg,
  };
  activeFixtures.push(fixture);
  return fixture;
}

afterEach(async () => {
  while (activeFixtures.length > 0) {
    const f = activeFixtures.pop()!;
    await f.running.close();
    fs.rmSync(path.dirname(f.workspaceDir), { recursive: true, force: true });
  }
});

function rawRequest(params: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: params.port,
        method: params.method,
        path: params.path,
        headers: params.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (params.body !== undefined) {
      req.write(params.body);
    }
    req.end();
  });
}

function extractCsrf(html: string): string {
  const m = html.match(/name="csrf_token"\s+value="([^"]+)"/);
  if (!m?.[1]) throw new Error("csrf_token not found in approval HTML");
  return m[1];
}

async function completeFullOAuthFlow(
  f: TestFixture,
  redirectUri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-12345",
): Promise<{
  accessToken: string;
  refreshToken: string;
  cookie: string;
  code: string;
  verifier: string;
}> {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = pkceS256(verifier);
  const state = "state_abc123";

  const authGet = await rawRequest({
    port: f.running.port,
    method: "GET",
    path:
      `/oauth/authorize?response_type=code` +
      `&client_id=${encodeURIComponent(f.clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&state=${encodeURIComponent(state)}` +
      `&code_challenge=${encodeURIComponent(challenge)}` +
      `&code_challenge_method=S256`,
    headers: { Host: f.publicHost },
  });
  expect(authGet.status).toBe(200);
  expect(authGet.headers["x-frame-options"]).toBe("DENY");
  expect(authGet.headers["content-security-policy"]).toContain(
    "frame-ancestors 'none'",
  );
  const csrf = extractCsrf(authGet.body);

  // Browser POST from our own public origin MUST succeed (regression test against design doc bug!).
  const form = new URLSearchParams({
    csrf_token: csrf,
    client_id: f.clientId,
    redirect_uri: redirectUri,
    state,
    scope: "mcp:read mcp:write",
    code_challenge: challenge,
    code_challenge_method: "S256",
    owner_code: f.ownerCode,
  });
  const authPost = await rawRequest({
    port: f.running.port,
    method: "POST",
    path: "/oauth/authorize",
    headers: {
      Host: f.publicHost,
      Origin: `https://${f.publicHost}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });
  expect(authPost.status).toBe(302);
  const loc = new URL(authPost.headers.location!);
  expect(loc.searchParams.get("state")).toBe(state);
  expect(loc.searchParams.get("iss")).toBe(`https://${f.publicHost}`);
  const code = loc.searchParams.get("code")!;
  expect(code).toMatch(/^mcp_code_/);

  const setCookie = authPost.headers["set-cookie"]?.[0] ?? "";
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("Secure");
  expect(setCookie).toContain("SameSite=Lax");
  const cookie = setCookie.split(";")[0]!;

  const tokenResp = await rawRequest({
    port: f.running.port,
    method: "POST",
    path: "/oauth/token",
    headers: {
      Host: f.publicHost,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: f.clientId,
      client_secret: f.clientSecret,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    }).toString(),
  });
  expect(tokenResp.status).toBe(200);
  const tokJson = JSON.parse(tokenResp.body) as {
    access_token: string;
    refresh_token: string;
    token_type: string;
  };
  expect(tokJson.token_type).toBe("Bearer");
  return {
    accessToken: tokJson.access_token,
    refreshToken: tokJson.refresh_token,
    cookie,
    code,
    verifier,
  };
}

async function callMcp(
  f: TestFixture,
  token: string,
  rpcBody: Record<string, unknown>,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await rawRequest({
    port: f.running.port,
    method: "POST",
    path: "/mcp",
    headers: {
      Host: f.publicHost,
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(rpcBody),
  });
  return {
    status: res.status,
    json: JSON.parse(res.body) as Record<string, unknown>,
  };
}

describe("Security Matrix T-01 through T-12 & OAuth 2.1", () => {
  it("T-01 & T-02: blocks unauthenticated and invalid-bearer /mcp across POST, GET, DELETE", async () => {
    const f = await setupFixture();
    for (const method of ["POST", "GET", "DELETE"]) {
      const r1 = await rawRequest({
        port: f.running.port,
        method,
        path: "/mcp",
        headers: { Host: f.publicHost },
      });
      expect(r1.status).toBe(401);
      expect(r1.headers["www-authenticate"]).toContain(
        ".well-known/oauth-protected-resource",
      );
    }

    const rBad = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: { Host: f.publicHost, Authorization: "Bearer mcp_at_fake" },
      body: "{}",
    });
    expect(rBad.status).toBe(401);
  });

  it("T-03: disables DCR by default and hides registration_endpoint", async () => {
    const f = await setupFixture({ allowDcr: false });
    const meta = await rawRequest({
      port: f.running.port,
      method: "GET",
      path: "/.well-known/oauth-authorization-server",
      headers: { Host: f.publicHost },
    });
    expect(meta.status).toBe(200);
    const metaJson = JSON.parse(meta.body) as Record<string, unknown>;
    expect(metaJson.registration_endpoint).toBeUndefined();
    expect(metaJson.revocation_endpoint).toBe(
      `https://${f.publicHost}/oauth/revoke`,
    );

    const dcr = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/register",
      headers: { Host: f.publicHost, "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://oauth-redirect.googleusercontent.com/r/x"],
      }),
    });
    expect(dcr.status).toBe(404);
  });

  it("T-04 & T-05: rejects untrusted redirect_uri and missing/plain PKCE", async () => {
    const f = await setupFixture();
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = pkceS256(verifier);

    // Untrusted redirect_uri
    const badRedir = await rawRequest({
      port: f.running.port,
      method: "GET",
      path:
        `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
        `&redirect_uri=${encodeURIComponent("https://evil.example/cb")}` +
        `&state=s1&code_challenge=${challenge}&code_challenge_method=S256`,
      headers: { Host: f.publicHost },
    });
    expect(badRedir.status).toBe(400);

    // Plain PKCE rejected
    const plainPkce = await rawRequest({
      port: f.running.port,
      method: "GET",
      path:
        `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
        `&redirect_uri=${encodeURIComponent("https://oauth-redirect.googleusercontent.com/r/abc")}` +
        `&state=s1&code_challenge=${challenge}&code_challenge_method=plain`,
      headers: { Host: f.publicHost },
    });
    expect(plainPkce.status).toBe(400);
  });

  it("T-06 & T-07 & T-12: single-use auth code, refresh rotation replay revokes family, and zero plaintext on disk", async () => {
    const f = await setupFixture({ refreshRotationGraceSec: 0 });
    const redirectUri =
      "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-999";
    const flow = await completeFullOAuthFlow(f, redirectUri);

    // T-06: replaying auth code fails
    const replayCode = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: f.clientId,
        client_secret: f.clientSecret,
        code: flow.code,
        redirect_uri: redirectUri,
        code_verifier: flow.verifier,
      }).toString(),
    });
    expect(replayCode.status).toBe(400);

    // T-07: rotate refresh token once (succeeds)
    const rot1 = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: f.clientId,
        client_secret: f.clientSecret,
        refresh_token: flow.refreshToken,
      }).toString(),
    });
    expect(rot1.status).toBe(200);
    const rot1Json = JSON.parse(rot1.body) as {
      access_token: string;
      refresh_token: string;
    };
    expect(rot1Json.refresh_token).not.toBe(flow.refreshToken);

    // Replaying the old refresh token outside grace window triggers family revocation!
    const replayRt = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: f.clientId,
        client_secret: f.clientSecret,
        refresh_token: flow.refreshToken,
      }).toString(),
    });
    expect(replayRt.status).toBe(400);

    // Even the newly issued access_token from that family is now revoked!
    const afterRevoke = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${rot1Json.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(afterRevoke.status).toBe(401);

    // T-12: verify zero plaintext secrets/tokens on disk
    const storeRaw = fs.readFileSync(f.cfg.storePath, "utf8");
    const secretsRaw = fs.readFileSync(f.cfg.secretsPath, "utf8");
    const auditRaw = fs.readFileSync(f.cfg.auditLogPath, "utf8");
    for (const secret of [
      flow.accessToken,
      flow.refreshToken,
      flow.code,
      f.clientSecret,
      f.ownerCode,
    ]) {
      expect(storeRaw).not.toContain(secret);
      expect(secretsRaw).not.toContain(secret);
      expect(auditRaw).not.toContain(secret);
    }
  });

  it("T-08 & T-09: enforces Host/Origin guard, payload limit (413), and owner_code brute-force rate limit (429)", async () => {
    const f = await setupFixture();

    const evilHost = await rawRequest({
      port: f.running.port,
      method: "GET",
      path: "/healthz",
      headers: { Host: "evil.example" },
    });
    expect(evilHost.status).toBe(403);
    expect(evilHost.headers["access-control-allow-origin"]).toBeUndefined();

    const evilOrigin = await rawRequest({
      port: f.running.port,
      method: "GET",
      path: "/healthz",
      headers: { Host: f.publicHost, Origin: "https://evil.example" },
    });
    expect(evilOrigin.status).toBe(403);

    // Oversized body -> 413
    const huge = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "a".repeat(f.cfg.settings.limits.maxBodyBytes + 1024),
    });
    expect(huge.status).toBe(413);

    // Brute-force wrong owner_code -> 429 on 6th attempt
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = pkceS256(verifier);
    const redirectUri =
      "https://oauth-redirect.googleusercontent.com/r/bf-test";
    const getResp = await rawRequest({
      port: f.running.port,
      method: "GET",
      path:
        `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&state=bf&code_challenge=${challenge}&code_challenge_method=S256`,
      headers: { Host: f.publicHost },
    });
    const csrf = extractCsrf(getResp.body);

    for (let i = 0; i < 5; i++) {
      const failResp = await rawRequest({
        port: f.running.port,
        method: "POST",
        path: "/oauth/authorize",
        headers: {
          Host: f.publicHost,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          csrf_token: csrf,
          client_id: f.clientId,
          redirect_uri: redirectUri,
          state: "bf",
          code_challenge: challenge,
          code_challenge_method: "S256",
          owner_code: "wrong-code",
        }).toString(),
      });
      expect(failResp.status).toBe(403);
    }

    const limitedResp = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/authorize",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf_token: csrf,
        client_id: f.clientId,
        redirect_uri: redirectUri,
        state: "bf",
        code_challenge: challenge,
        code_challenge_method: "S256",
        owner_code: "wrong-code",
      }).toString(),
    });
    expect(limitedResp.status).toBe(429);
    expect(limitedResp.headers["retry-after"]).toBeDefined();
  });

  it("supports trusted-host one-click cookie approval and rejects CSRF tampering", async () => {
    const f = await setupFixture();
    const redirectUri =
      "https://oauth-redirect.googleusercontent.com/r/oneclick-1";
    const flow = await completeFullOAuthFlow(f, redirectUri);

    const verifier2 = crypto.randomBytes(32).toString("base64url");
    const challenge2 = pkceS256(verifier2);
    const get2 = await rawRequest({
      port: f.running.port,
      method: "GET",
      path:
        `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&state=s2&code_challenge=${challenge2}&code_challenge_method=S256`,
      headers: { Host: f.publicHost, Cookie: flow.cookie },
    });
    expect(get2.status).toBe(200);
    expect(get2.body).toContain("Owner session active");
    const csrf2 = extractCsrf(get2.body);

    // Tampered CSRF rejected
    const badCsrf = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/authorize",
      headers: {
        Host: f.publicHost,
        Cookie: flow.cookie,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf_token: "123.fake.deadbeef",
        client_id: f.clientId,
        redirect_uri: redirectUri,
        state: "s2",
        code_challenge: challenge2,
        code_challenge_method: "S256",
      }).toString(),
    });
    expect(badCsrf.status).toBe(403);

    // Valid cookie + CSRF succeeds without owner_code
    const ok2 = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/authorize",
      headers: {
        Host: f.publicHost,
        Origin: `https://${f.publicHost}`,
        Cookie: flow.cookie,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf_token: csrf2,
        client_id: f.clientId,
        redirect_uri: redirectUri,
        state: "s2",
        code_challenge: challenge2,
        code_challenge_method: "S256",
      }).toString(),
    });
    expect(ok2.status).toBe(302);
  });

  it("supports RFC 7009 /oauth/revoke and constrained DCR when explicitly enabled", async () => {
    const f = await setupFixture({ allowDcr: true });

    // Evil redirect_uri still rejected in DCR
    const badDcr = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/register",
      headers: { Host: f.publicHost, "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://attacker.example/cb"] }),
    });
    expect(badDcr.status).toBe(400);

    // Allowed Google redirect_uri succeeds
    const goodDcr = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/register",
      headers: { Host: f.publicHost, "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini",
        redirect_uris: [
          "https://oauth-redirect.googleusercontent.com/r/dcr-test",
        ],
      }),
    });
    expect(goodDcr.status).toBe(201);

    // Test RFC 7009 revocation with static client
    const flow = await completeFullOAuthFlow(f);
    const rev = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/revoke",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: f.clientId,
        client_secret: f.clientSecret,
        token: flow.accessToken,
      }).toString(),
    });
    expect(rev.status).toBe(200);

    const checkRevoked = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${flow.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(checkRevoked.status).toBe(401);
  });

  it("T-10 & T-11: end-to-end MCP tool calls enforce workspace boundaries and secret protection", async () => {
    const f = await setupFixture({ profile: "workspace" });
    const flow = await completeFullOAuthFlow(f);

    // 1. tools/list
    const listResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    expect(listResp.status).toBe(200);
    const tools = (
      listResp.json.result as { tools: Array<{ name: string }> }
    ).tools.map((t) => t.name);
    expect(tools).toContain("list_files");
    expect(tools).toContain("read_file");
    expect(tools).toContain("search_files");
    expect(tools).toContain("edit_file");
    expect(tools).toContain("write_file");
    expect(tools).toContain("run_task");
    expect(tools).not.toContain("run_shell"); // disabled by default in workspace profile

    // 2. read_file succeeds on allowed file
    const readOk = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "hello.txt" } },
    });
    const readOkText = (
      readOk.json.result as { content: Array<{ text: string }> }
    ).content[0]!.text;
    expect(readOkText).toContain("hello gemini");

    // 3. read_file blocks .env (T-11)
    const readEnv = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: ".env" } },
    });
    const readEnvResult = readEnv.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(readEnvResult.isError).toBe(true);
    expect(readEnvResult.content[0]!.text).toContain("SENSITIVE_FILE_BLOCKED");

    // 4. read_file blocks path traversal to server secrets.json (T-10)
    const readSecrets = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "read_file",
        arguments: { path: "../data/secrets.json" },
      },
    });
    const readSecResult = readSecrets.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(readSecResult.isError).toBe(true);
    expect(readSecResult.content[0]!.text).toContain(
      "PROTECTED_SERVER_DIRECTORY",
    );

    // 5. search_files finds text while skipping .env
    const searchResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "search_files", arguments: { query: "gemini" } },
    });
    const searchText = (
      searchResp.json.result as { content: Array<{ text: string }> }
    ).content[0]!.text;
    expect(searchText).toContain("hello.txt:2:");

    const searchEnvResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "search_files", arguments: { query: "TOP_SECRET" } },
    });
    const searchEnvText = (
      searchEnvResp.json.result as { content: Array<{ text: string }> }
    ).content[0]!.text;
    expect(searchEnvText).toBe("No matches found.");

    // 6. write_file + edit_file work cleanly inside workspace
    const writeResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "write_file",
        arguments: { path: "notes/draft.md", content: "Hello World" },
      },
    });
    expect(
      (writeResp.json.result as { isError?: boolean }).isError,
    ).toBeUndefined();

    const editResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "edit_file",
        arguments: {
          path: "notes/draft.md",
          oldString: "World",
          newString: "Gemini",
        },
      },
    });
    expect(
      (editResp.json.result as { isError?: boolean }).isError,
    ).toBeUndefined();
    expect(
      fs.readFileSync(path.join(f.workspaceDir, "notes", "draft.md"), "utf8"),
    ).toBe("Hello Gemini");
  });

  it("readonly profile exposes only read/list/search tools", async () => {
    const f = await setupFixture({ profile: "readonly" });
    const flow = await completeFullOAuthFlow(f);
    const listResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const tools = (
      listResp.json.result as { tools: Array<{ name: string }> }
    ).tools.map((t) => t.name);
    expect(tools).toEqual(["list_files", "read_file", "search_files"]);
  });

  it("power profile runs safe shell commands with sanitized env and blocks dangerous commands", async () => {
    const f = await setupFixture({ profile: "power", shellEnabled: true });
    const flow = await completeFullOAuthFlow(f);

    const okShell = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "run_shell",
        arguments: { command: "Write-Output 'hello-from-pwsh'" },
      },
    });
    const okRes = okShell.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(okRes.isError).toBeUndefined();
    expect(okRes.content[0]!.text).toContain("hello-from-pwsh");

    const badShell = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "run_shell",
        arguments: { command: "powershell -ec SQBFAFgA" },
      },
    });
    const badRes = badShell.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(badRes.isError).toBe(true);
    expect(badRes.content[0]!.text).toContain(
      "hard_denied:powershell_encoded_command",
    );
  });

  it("refresh rotation grace window allows one transient retry, then revokes family on second replay", async () => {
    const f = await setupFixture({ refreshRotationGraceSec: 30 });
    const flow = await completeFullOAuthFlow(f);

    const refresh = (rt: string) =>
      rawRequest({
        port: f.running.port,
        method: "POST",
        path: "/oauth/token",
        headers: {
          Host: f.publicHost,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: f.clientId,
          client_secret: f.clientSecret,
          refresh_token: rt,
        }).toString(),
      });

    const r1 = await refresh(flow.refreshToken);
    expect(r1.status).toBe(200);
    const r2 = await refresh(flow.refreshToken);
    expect(r2.status).toBe(200);
    const r2Json = JSON.parse(r2.body) as { access_token: string };
    const r3 = await refresh(flow.refreshToken);
    expect(r3.status).toBe(400);

    const checkAccess = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${r2Json.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(checkAccess.status).toBe(401);
  });
});
