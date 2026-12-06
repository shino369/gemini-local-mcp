import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  createDefaultSettings,
  type LoadedRuntimeConfig,
  type SecretsConfig,
  type SecurityProfile,
} from "../src/config.js";
import { pkceS256, sha256Hex } from "../src/oauth/crypto.js";
import { OAuthTokenStore } from "../src/oauth/store.js";
import {
  startGeminiLocalMcpServer,
  type RunningMcpServer,
} from "../src/server.js";

interface TestFixture {
  workspaceDir: string;
  dataDir: string;
  serverInstallDir: string;
  running: RunningMcpServer;
  baseUrl: string;
  publicHost: string;
  clientId: string;
  clientSecret: string;
  ownerCode: string;
  cfg: LoadedRuntimeConfig;
}

const DIST_CLI = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "dist",
  "cli.js",
);

const activeFixtures: TestFixture[] = [];

async function setupFixture(opts?: {
  profile?: SecurityProfile;
  allowDcr?: boolean;
  refreshRotationGraceSec?: number;
  shellEnabled?: boolean;
  maxReadBytes?: number;
  extraDeny?: string[];
}): Promise<TestFixture> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "glm-e2e-"));
  const workspaceDir = path.join(root, "workspace");
  const dataDir = path.join(root, "data");
  const serverInstallDir = path.join(workspaceDir, "server-install");
  fs.mkdirSync(workspaceDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(serverInstallDir, { recursive: true });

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
  fs.writeFileSync(
    path.join(workspaceDir, "credentials.json"),
    '{"secret":"NON_DOTFILE_CRED"}\n',
    "utf8",
  );
  fs.writeFileSync(
    path.join(workspaceDir, "SECRET.PEM"),
    "PRIVATE_KEY_UPPERCASE\n",
    "utf8",
  );
  fs.writeFileSync(
    path.join(serverInstallDir, "cli.js"),
    "SERVER_INSTALL_SECRET\n",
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
  if (opts?.maxReadBytes !== undefined) {
    settings.limits.maxReadBytes = opts.maxReadBytes;
  }
  if (opts?.extraDeny) {
    settings.permissions.deny.push(...opts.extraDeny);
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

  const running = await startGeminiLocalMcpServer(cfg, [serverInstallDir]);
  const fixture: TestFixture = {
    workspaceDir,
    dataDir,
    serverInstallDir,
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
  opts?: {
    redirectUri?: string;
    scope?: string;
    useBasicAuth?: boolean;
    clientId?: string;
    clientSecret?: string;
  },
): Promise<{
  accessToken: string;
  refreshToken: string;
  cookie: string;
  code: string;
  verifier: string;
}> {
  const redirectUri =
    opts?.redirectUri ??
    "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-12345";
  const clientId = opts?.clientId ?? f.clientId;
  const clientSecret = opts?.clientSecret ?? f.clientSecret;
  const scope = opts?.scope ?? "mcp:read mcp:write";

  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = pkceS256(verifier);
  const state = "state_abc123";

  const authGet = await rawRequest({
    port: f.running.port,
    method: "GET",
    path:
      `/oauth/authorize?response_type=code` +
      `&client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&state=${encodeURIComponent(state)}` +
      `&scope=${encodeURIComponent(scope)}` +
      `&code_challenge=${encodeURIComponent(challenge)}` +
      `&code_challenge_method=S256`,
    headers: { Host: f.publicHost },
  });
  expect(authGet.status).toBe(200);
  expect(authGet.headers["x-frame-options"]).toBe("DENY");
  expect(authGet.headers["referrer-policy"]).toBe("same-origin");
  expect(authGet.headers["content-security-policy"]).toContain(
    "frame-ancestors 'none'",
  );
  expect(authGet.headers["content-security-policy"]).toContain(
    "https://gemini.google.com",
  );
  const csrf = extractCsrf(authGet.body);

  const form = new URLSearchParams({
    csrf_token: csrf,
    client_id: clientId,
    redirect_uri: redirectUri,
    state,
    scope,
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

  const tokenBody = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  const tokenHeaders: Record<string, string> = {
    Host: f.publicHost,
    "Content-Type": "application/x-www-form-urlencoded",
  };
  if (opts?.useBasicAuth) {
    tokenHeaders.Authorization = `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString("base64")}`;
  } else {
    tokenBody.set("client_id", clientId);
    tokenBody.set("client_secret", clientSecret);
  }

  const tokenResp = await rawRequest({
    port: f.running.port,
    method: "POST",
    path: "/oauth/token",
    headers: tokenHeaders,
    body: tokenBody.toString(),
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
): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  json: Record<string, unknown>;
}> {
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
    headers: res.headers,
    json: JSON.parse(res.body) as Record<string, unknown>,
  };
}

describe("Security Matrix T-01 through T-12, Audit Regressions & OAuth 2.1", () => {
  it("T-01 & T-02 & RFC 9728 §3.1: blocks unauthenticated /mcp, serves both PRM paths, returns 405 on authed GET /mcp", async () => {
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

    // Both RFC 9728 root and /mcp path-inserted metadata endpoints return 200
    for (const prmPath of [
      "/.well-known/oauth-protected-resource",
      "/.well-known/oauth-protected-resource/mcp",
    ]) {
      const prm = await rawRequest({
        port: f.running.port,
        method: "GET",
        path: prmPath,
        headers: { Host: `${f.publicHost}:443` }, // also verifies :443 Host acceptance
      });
      expect(prm.status).toBe(200);
      expect(JSON.parse(prm.body).resource).toBe(`https://${f.publicHost}/mcp`);
    }

    // Authenticated GET /mcp returns 405 (stateless mode; prevents leaked SSE streams)
    const flow = await completeFullOAuthFlow(f, { useBasicAuth: true });
    const authedGet = await rawRequest({
      port: f.running.port,
      method: "GET",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${flow.accessToken}`,
      },
    });
    expect(authedGet.status).toBe(405);
    expect(authedGet.headers.allow).toContain("POST");
  });

  it("T-03 & T-04 & T-05: disables DCR by default, rejects untrusted/encoded-traversal redirect_uri, bad resource, and plain PKCE", async () => {
    const f = await setupFixture({ allowDcr: false });
    const meta = await rawRequest({
      port: f.running.port,
      method: "GET",
      path: "/.well-known/oauth-authorization-server",
      headers: { Host: f.publicHost },
    });
    expect(meta.status).toBe(200);
    expect(JSON.parse(meta.body).registration_endpoint).toBeUndefined();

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

    const challenge = pkceS256(crypto.randomBytes(32).toString("base64url"));
    for (const badUri of [
      "https://evil.example/cb",
      "https://oauth-redirect.googleusercontent.com/r/%2e%2e/other",
    ]) {
      const r = await rawRequest({
        port: f.running.port,
        method: "GET",
        path:
          `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
          `&redirect_uri=${encodeURIComponent(badUri)}` +
          `&state=s1&code_challenge=${challenge}&code_challenge_method=S256`,
        headers: { Host: f.publicHost },
      });
      expect(r.status).toBe(400);
    }

    // Wrong RFC 8707 resource rejected
    const badRes = await rawRequest({
      port: f.running.port,
      method: "GET",
      path:
        `/oauth/authorize?response_type=code&client_id=${f.clientId}` +
        `&redirect_uri=${encodeURIComponent("https://oauth-redirect.googleusercontent.com/r/abc")}` +
        `&state=s1&resource=${encodeURIComponent("https://other.example/mcp")}` +
        `&code_challenge=${challenge}&code_challenge_method=S256`,
      headers: { Host: f.publicHost },
    });
    expect(badRes.status).toBe(400);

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

  it("T-06 & T-07 & T-12 & H6: single-use code, refresh replay revokes family, live CLI revoke-all takes immediate effect, zero plaintext on disk", async () => {
    const f = await setupFixture({ refreshRotationGraceSec: 0 });
    const redirectUri =
      "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-999";
    const flow = await completeFullOAuthFlow(f, { redirectUri });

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

    // H6: external CLI revoke-all immediately invalidates tokens in the RUNNING server without restart!
    const cliStore = new OAuthTokenStore(f.cfg.storePath);
    cliStore.revokeAll();
    const afterCliRevoke = await rawRequest({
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
    expect(afterCliRevoke.status).toBe(401);

    // Issue fresh pair and verify T-07 rotation + replay family revocation
    const flow2 = await completeFullOAuthFlow(f, { redirectUri });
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
        refresh_token: flow2.refreshToken,
      }).toString(),
    });
    expect(rot1.status).toBe(200);
    const rot1Json = JSON.parse(rot1.body) as {
      access_token: string;
      refresh_token: string;
    };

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
        refresh_token: flow2.refreshToken,
      }).toString(),
    });
    expect(replayRt.status).toBe(400);

    const afterReplay = await rawRequest({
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
    expect(afterReplay.status).toBe(401);

    // T-12: verify zero plaintext secrets/tokens on disk
    const storeRaw = fs.readFileSync(f.cfg.storePath, "utf8");
    const secretsRaw = fs.readFileSync(f.cfg.secretsPath, "utf8");
    const auditRaw = fs.readFileSync(f.cfg.auditLogPath, "utf8");
    for (const secret of [
      flow2.accessToken,
      flow2.refreshToken,
      flow2.code,
      f.clientSecret,
      f.ownerCode,
    ]) {
      expect(storeRaw).not.toContain(secret);
      expect(secretsRaw).not.toContain(secret);
      expect(auditRaw).not.toContain(secret);
    }
  });

  it("H7: refresh grace window invalidates previous child pair (prevents parallel token chain fork)", async () => {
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

    // 1st refresh mints child1 (at1, rt1)
    const r1 = await refresh(flow.refreshToken);
    expect(r1.status).toBe(200);
    const child1 = JSON.parse(r1.body) as {
      access_token: string;
      refresh_token: string;
    };

    // 2nd refresh with old token inside grace window succeeds AND invalidates child1!
    const r2 = await refresh(flow.refreshToken);
    expect(r2.status).toBe(200);
    const child2 = JSON.parse(r2.body) as {
      access_token: string;
      refresh_token: string;
    };

    // child1's access token must now be dead (no parallel fork!).
    const checkChild1At = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${child1.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(checkChild1At.status).toBe(401);

    // Presenting the superseded child1 refresh token triggers reuse_detected
    // and revokes the entire token family (killing child2's access + refresh too).
    const checkChild1Rt = await refresh(child1.refresh_token);
    expect(checkChild1Rt.status).toBe(400);

    const checkChild2At = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${child2.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(checkChild2At.status).toBe(401);

    const checkChild2Rt = await refresh(child2.refresh_token);
    expect(checkChild2Rt.status).toBe(400);
  });

  it("revokes token family if parent is replayed inside grace after child was already rotated", async () => {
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

    // Real client rotates RT0 -> RT1, then RT1 -> RT3 within the 30s grace window.
    const r1 = await refresh(flow.refreshToken);
    expect(r1.status).toBe(200);
    const child1 = JSON.parse(r1.body) as {
      access_token: string;
      refresh_token: string;
    };

    const r3 = await refresh(child1.refresh_token);
    expect(r3.status).toBe(200);
    const child3 = JSON.parse(r3.body) as {
      access_token: string;
      refresh_token: string;
    };

    // Attacker replays RT0 within grace: because RT1 was already rotated, this must
    // fail with 400 and revoke the entire family (including child3).
    const replayParent = await refresh(flow.refreshToken);
    expect(replayParent.status).toBe(400);

    const checkChild3At = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${child3.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(checkChild3At.status).toBe(401);

    const checkChild3Rt = await refresh(child3.refresh_token);
    expect(checkChild3Rt.status).toBe(400);
  });

  it("T-08 & T-09: enforces Host/Origin guard, payload limit (413 + Connection: close), and owner_code rate limit (429)", async () => {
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
    expect(huge.headers.connection).toBe("close");

    const challenge = pkceS256(crypto.randomBytes(32).toString("base64url"));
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

  it("supports DCR pairing followed by allowDcr=false without breaking the paired client (Rev-H3)", async () => {
    const f = await setupFixture({ allowDcr: true });
    const dcrRedirect =
      "https://oauth-redirect.googleusercontent.com/r/dcr-paired";

    const goodDcr = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/register",
      headers: { Host: f.publicHost, "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini",
        redirect_uris: [dcrRedirect],
        token_endpoint_auth_method: "client_secret_basic",
      }),
    });
    expect(goodDcr.status).toBe(201);
    const dcrCreds = JSON.parse(goodDcr.body) as {
      client_id: string;
      client_secret: string;
      token_endpoint_auth_method: string;
    };
    expect(dcrCreds.token_endpoint_auth_method).toBe("client_secret_basic");

    // Complete full OAuth with the dynamic client
    const flow = await completeFullOAuthFlow(f, {
      redirectUri: dcrRedirect,
      clientId: dcrCreds.client_id,
      clientSecret: dcrCreds.client_secret,
      useBasicAuth: true,
    });

    // Now disable allowDcr (simulating README post-pairing hardening) and restart server on same dataDir
    await f.running.close();
    f.cfg.settings.oauth.allowDcr = false;
    f.running = await startGeminiLocalMcpServer(f.cfg, [f.serverInstallDir]);

    // New DCR is blocked (404), but the already-paired client can still refresh!
    const blockedDcr = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/register",
      headers: { Host: f.publicHost, "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [dcrRedirect] }),
    });
    expect(blockedDcr.status).toBe(404);

    const refreshResp = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${dcrCreds.client_id}:${dcrCreds.client_secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: flow.refreshToken,
      }).toString(),
    });
    expect(refreshResp.status).toBe(200);
  });

  it("T-10, T-11, H1, H2, H5, Rev-Eng-H1: MCP tools block non-dotfile secrets, server install dir, ReDoS, OOM, and preserve $ in edit_file", async () => {
    const f = await setupFixture({ profile: "workspace", maxReadBytes: 4096 });
    const flow = await completeFullOAuthFlow(f);

    // 1. search_files must NOT leak credentials.json, SECRET.PEM, .env, or serverInstallDir (H1)
    for (const secretNeedle of [
      "TOP_SECRET",
      "NON_DOTFILE_CRED",
      "PRIVATE_KEY_UPPERCASE",
      "SERVER_INSTALL_SECRET",
    ]) {
      const resp = await callMcp(f, flow.accessToken, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "search_files", arguments: { query: secretNeedle } },
      });
      expect(resp.headers["x-content-type-options"]).toBe("nosniff");
      const text = (resp.json.result as { content: Array<{ text: string }> })
        .content[0]!.text;
      expect(text).toBe("No matches found.");
    }

    // 2. search_files rejects ReDoS pattern and oversized single file (H2)
    const redosResp = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "search_files",
        arguments: { query: "((a+)+)\\1", isRegex: true },
      },
    });
    expect((redosResp.json.result as { isError?: boolean }).isError).toBe(true);

    fs.writeFileSync(
      path.join(f.workspaceDir, "big.txt"),
      "x".repeat(8192),
      "utf8",
    );
    const bigSearch = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "search_files",
        arguments: { query: "x", path: "big.txt" },
      },
    });
    expect((bigSearch.json.result as { isError?: boolean }).isError).toBe(true);

    // 3. write_file cannot overwrite server install dir (H5) or .git/config (C1)
    const writeInstall = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "write_file",
        arguments: { path: "server-install/cli.js", content: "pwned" },
      },
    });
    expect((writeInstall.json.result as { isError?: boolean }).isError).toBe(
      true,
    );

    const writeGit = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "write_file",
        arguments: {
          path: "sub/.git/config",
          content: "[core]\nfsmonitor=evil",
        },
      },
    });
    expect((writeGit.json.result as { isError?: boolean }).isError).toBe(true);

    // 4. edit_file preserves literal `$$`, `$&`, `$'` sequences without corruption
    await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "write_file",
        arguments: { path: "script.ps1", content: "PRICE=PLACEHOLDER" },
      },
    });
    const editDollar = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "edit_file",
        arguments: {
          path: "script.ps1",
          oldString: "PLACEHOLDER",
          newString: "$$10 $& $'",
        },
      },
    });
    expect(
      (editDollar.json.result as { isError?: boolean }).isError,
    ).toBeUndefined();
    expect(
      fs.readFileSync(path.join(f.workspaceDir, "script.ps1"), "utf8"),
    ).toBe("PRICE=$$10 $& $'");

    // 5. list_files on a regular file returns an error (not silent 0 entries)
    const listFile = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "list_files", arguments: { path: "hello.txt" } },
    });
    expect((listFile.json.result as { isError?: boolean }).isError).toBe(true);

    // 6. mcp:read-only token cannot call write_file (M1)
    const readOnlyFlow = await completeFullOAuthFlow(f, { scope: "mcp:read" });
    const writeWithReadScope = await callMcp(f, readOnlyFlow.accessToken, {
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: {
        name: "write_file",
        arguments: { path: "denied.txt", content: "nope" },
      },
    });
    const wrRes = writeWithReadScope.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(wrRes.isError).toBe(true);
    expect(wrRes.content[0]!.text).toContain("insufficient_scope:mcp:write");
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

  it("power profile runs safe shell commands and blocks obfuscated dangerous commands", async () => {
    const f = await setupFixture({ profile: "power", shellEnabled: true });
    const flow = await completeFullOAuthFlow(f);

    const safeCmd =
      process.platform === "win32"
        ? "Write-Output 'hello-shell'"
        : "echo hello-shell";
    const okShell = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "run_shell", arguments: { command: safeCmd } },
    });
    const okRes = okShell.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(okRes.isError).toBeUndefined();
    expect(okRes.content[0]!.text).toContain("hello-shell");

    for (const evilCmd of [
      "powershell -ec SQBFAFgA",
      "i`ex 'whoami'",
      "pw`sh -e`c SQBFAFgA",
    ]) {
      const badShell = await callMcp(f, flow.accessToken, {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "run_shell", arguments: { command: evilCmd } },
      });
      expect((badShell.json.result as { isError?: boolean }).isError).toBe(
        true,
      );
    }
  });

  it("review regressions: Read deny applies to search_files, broad search truncates cleanly, anonymous floods cannot DoS legit refresh, __proto__ returns 401, and client rotation invalidates old tokens", async () => {
    const f = await setupFixture({
      extraDeny: ["Read(**/secret-notes/**)"],
    });
    const flow = await completeFullOAuthFlow(f);

    // 1. User Read(...) deny rule blocks both direct-file and directory search_files (#2)
    fs.mkdirSync(path.join(f.workspaceDir, "secret-notes"), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(f.workspaceDir, "secret-notes", "diary.txt"),
      "my bank PIN is 4321\n",
      "utf8",
    );
    const directSearch = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: {
        name: "search_files",
        arguments: { path: "secret-notes/diary.txt", query: "PIN" },
      },
    });
    const directRes = directSearch.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(directRes.isError).toBe(true);
    expect(directRes.content[0]!.text).toContain("denied_by_rule");

    const dirSearch = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: {
        name: "search_files",
        arguments: { path: ".", query: "PIN" },
      },
    });
    const dirRes = dirSearch.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(dirRes.isError).toBeUndefined();
    expect(dirRes.content[0]!.text).toBe("No matches found.");

    // 2. Broad search over >256 KiB of matches returns maxSearchMatches lines instead of failing (#4)
    const manyDir = path.join(f.workspaceDir, "many");
    fs.mkdirSync(manyDir, { recursive: true });
    const repeated = "const hello = 'world';\n".repeat(100);
    for (let i = 0; i < 300; i++) {
      fs.writeFileSync(path.join(manyDir, `f${i}.ts`), repeated, "utf8");
    }
    const broadSearch = await callMcp(f, flow.accessToken, {
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: {
        name: "search_files",
        arguments: { path: "many", query: "hello" },
      },
    });
    const broadRes = broadSearch.json.result as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    expect(broadRes.isError).toBeUndefined();
    const returnedLines = broadRes.content[0]!.text.split("\n").filter(Boolean);
    expect(returnedLines.length).toBe(f.cfg.settings.limits.maxSearchMatches);

    // 3. client_id=__proto__ / constructor returns 401 (never 500) (#8)
    for (const protoId of ["__proto__", "constructor"]) {
      const protoResp = await rawRequest({
        port: f.running.port,
        method: "POST",
        path: "/oauth/token",
        headers: {
          Host: f.publicHost,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: protoId,
          client_secret: "x",
          refresh_token: "x",
        }).toString(),
      });
      expect(protoResp.status).toBe(401);
    }

    // 4. 60+ anonymous /oauth/token requests trigger 429 for anonymous traffic,
    //    but a legit authenticated refresh still returns 200 (#3)
    for (let i = 0; i < 62; i++) {
      const anon = await rawRequest({
        port: f.running.port,
        method: "POST",
        path: "/oauth/token",
        headers: {
          Host: f.publicHost,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ grant_type: "refresh_token" }).toString(),
      });
      expect([401, 429]).toContain(anon.status);
    }
    const throttledAnon = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/oauth/token",
      headers: {
        Host: f.publicHost,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ grant_type: "refresh_token" }).toString(),
    });
    expect(throttledAnon.status).toBe(429);
    expect(throttledAnon.headers["retry-after"]).toBeDefined();

    const legitRefresh = await rawRequest({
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
    expect(legitRefresh.status).toBe(200);
    const refreshed = JSON.parse(legitRefresh.body) as {
      access_token: string;
    };

    // 5. Rewriting secrets.json with a new clientId invalidates old access tokens on /mcp (#6)
    const rotatedSecrets: SecretsConfig = {
      ...f.cfg.secrets,
      clientId: "gemini_mcp_newclient",
      clientSecretHash: sha256Hex("sec_new_client_secret_value"),
      cookieSecret: `ck_${"b".repeat(40)}`,
    };
    fs.writeFileSync(
      f.cfg.secretsPath,
      JSON.stringify(rotatedSecrets, null, 2),
      "utf8",
    );
    const afterSecretsRewrite = await rawRequest({
      port: f.running.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: f.publicHost,
        Authorization: `Bearer ${refreshed.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 23, method: "tools/list" }),
    });
    expect(afterSecretsRewrite.status).toBe(401);
  });

  it.skipIf(!fs.existsSync(DIST_CLI))(
    "CLI init --force revokes existing tokens in store.json (#6)",
    async () => {
      const f = await setupFixture();
      await completeFullOAuthFlow(f);
      execFileSync(
        process.execPath,
        [
          DIST_CLI,
          "init",
          "--force",
          "--host",
          f.publicHost,
          "--root",
          f.workspaceDir,
          "--data-dir",
          f.dataDir,
        ],
        { stdio: "ignore" },
      );
      const clearedStore = new OAuthTokenStore(f.cfg.storePath);
      expect(clearedStore.stats().activeAccessTokens).toBe(0);
      expect(clearedStore.stats().activeRefreshTokens).toBe(0);
    },
  );

  it.skipIf(process.platform === "win32")(
    "edit_file and write_file preserve existing POSIX file mode (+x) (#7)",
    async () => {
      const f = await setupFixture();
      const flow = await completeFullOAuthFlow(f);
      const scriptPath = path.join(f.workspaceDir, "run.sh");
      fs.writeFileSync(scriptPath, "#!/bin/sh\necho old\n", { mode: 0o755 });
      fs.chmodSync(scriptPath, 0o755);

      const editResp = await callMcp(f, flow.accessToken, {
        jsonrpc: "2.0",
        id: 30,
        method: "tools/call",
        params: {
          name: "edit_file",
          arguments: { path: "run.sh", oldString: "old", newString: "new" },
        },
      });
      expect(
        (editResp.json.result as { isError?: boolean }).isError,
      ).toBeUndefined();
      expect(fs.statSync(scriptPath).mode & 0o777).toBe(0o755);

      const writeResp = await callMcp(f, flow.accessToken, {
        jsonrpc: "2.0",
        id: 31,
        method: "tools/call",
        params: {
          name: "write_file",
          arguments: { path: "run.sh", content: "#!/bin/sh\necho rewritten\n" },
        },
      });
      expect(
        (writeResp.json.result as { isError?: boolean }).isError,
      ).toBeUndefined();
      expect(fs.statSync(scriptPath).mode & 0o777).toBe(0o755);
    },
  );

  it.runIf(process.platform === "darwin")(
    "write_file blocks case-variant path targeting serverInstallDir on macOS APFS (#1)",
    async () => {
      const f = await setupFixture();
      const flow = await completeFullOAuthFlow(f);
      const upperResp = await callMcp(f, flow.accessToken, {
        jsonrpc: "2.0",
        id: 32,
        method: "tools/call",
        params: {
          name: "write_file",
          arguments: { path: "SERVER-INSTALL/cli.js", content: "PWNED\n" },
        },
      });
      const res = upperResp.json.result as {
        isError?: boolean;
        content: Array<{ text: string }>;
      };
      expect(res.isError).toBe(true);
      expect(res.content[0]!.text).toContain("PROTECTED_SERVER_DIRECTORY");
      expect(
        fs.readFileSync(path.join(f.serverInstallDir, "cli.js"), "utf8"),
      ).toBe("SERVER_INSTALL_SECRET\n");
    },
  );
});
