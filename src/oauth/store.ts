import fs from "node:fs";
import path from "node:path";
import { randomToken, sha256Hex, timingSafeEqualStr } from "./crypto.js";

export interface DynamicClientRecord {
  clientId: string;
  secretHash: string;
  redirectUris: string[];
  clientName: string;
  createdAtSec: number;
}

export interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string | null;
  codeChallengeMethod: "S256" | null;
  scope: string;
  resource: string;
  expSec: number;
}

export interface AccessTokenRecord {
  clientId: string;
  familyId: string;
  scope: string;
  expSec: number;
}

export interface RefreshTokenRecord {
  clientId: string;
  familyId: string;
  scope: string;
  expSec: number;
  rotatedAtSec?: number;
  graceUsed?: boolean;
}

interface PersistedStore {
  version: 1;
  dynamicClients: Record<string, DynamicClientRecord>;
  codes: Record<string, AuthCodeRecord>;
  accessTokens: Record<string, AccessTokenRecord>;
  refreshTokens: Record<string, RefreshTokenRecord>;
}

function emptyStore(): PersistedStore {
  return {
    version: 1,
    dynamicClients: {},
    codes: {},
    accessTokens: {},
    refreshTokens: {},
  };
}

export interface TokenIssueResult {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  scope: string;
  familyId: string;
}

export class OAuthTokenStore {
  private readonly filePath: string;
  private data: PersistedStore;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    this.data = this.loadFromDisk();
  }

  private loadFromDisk(): PersistedStore {
    try {
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedStore>;
      return {
        version: 1,
        dynamicClients: parsed.dynamicClients ?? {},
        codes: parsed.codes ?? {},
        accessTokens: parsed.accessTokens ?? {},
        refreshTokens: parsed.refreshTokens ?? {},
      };
    } catch {
      return emptyStore();
    }
  }

  private saveToDisk(): void {
    const tmp = `${this.filePath}.tmp.${process.pid}`;
    const payload = JSON.stringify(this.data, null, 2);
    const fd = fs.openSync(
      tmp,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC,
      0o600,
    );
    try {
      fs.writeSync(fd, payload, null, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.filePath);
    try {
      fs.chmodSync(this.filePath, 0o600);
    } catch {
      // Windows NTFS ACLs are applied separately.
    }
  }

  purgeExpired(nowSec = Math.floor(Date.now() / 1000)): boolean {
    let changed = false;
    for (const [h, rec] of Object.entries(this.data.codes)) {
      if (rec.expSec <= nowSec) {
        delete this.data.codes[h];
        changed = true;
      }
    }
    for (const [h, rec] of Object.entries(this.data.accessTokens)) {
      if (rec.expSec <= nowSec) {
        delete this.data.accessTokens[h];
        changed = true;
      }
    }
    for (const [h, rec] of Object.entries(this.data.refreshTokens)) {
      if (rec.expSec <= nowSec) {
        delete this.data.refreshTokens[h];
        changed = true;
      }
    }
    if (changed) {
      this.saveToDisk();
    }
    return changed;
  }

  // ---- Dynamic clients (only when allowDcr: true) ----

  registerDynamicClient(params: {
    redirectUris: string[];
    clientName: string;
    maxClients: number;
    nowSec?: number;
  }): { clientId: string; clientSecret: string } | null {
    const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
    this.purgeExpired(nowSec);

    const existingCount = Object.keys(this.data.dynamicClients).length;
    if (existingCount >= params.maxClients) {
      // Evict oldest inactive client if possible.
      const activeIds = new Set<string>([
        ...Object.values(this.data.accessTokens).map((r) => r.clientId),
        ...Object.values(this.data.refreshTokens).map((r) => r.clientId),
      ]);
      const evictable = Object.values(this.data.dynamicClients)
        .filter((c) => !activeIds.has(c.clientId))
        .sort((a, b) => a.createdAtSec - b.createdAtSec);
      while (
        Object.keys(this.data.dynamicClients).length >= params.maxClients &&
        evictable.length > 0
      ) {
        const victim = evictable.shift()!;
        delete this.data.dynamicClients[victim.clientId];
      }
      if (Object.keys(this.data.dynamicClients).length >= params.maxClients) {
        return null;
      }
    }

    const clientId = randomToken("mcp_cli", 12);
    const clientSecret = randomToken("mcp_sec", 32);
    this.data.dynamicClients[clientId] = {
      clientId,
      secretHash: sha256Hex(clientSecret),
      redirectUris: params.redirectUris,
      clientName: params.clientName.slice(0, 120),
      createdAtSec: nowSec,
    };
    this.saveToDisk();
    return { clientId, clientSecret };
  }

  getDynamicClient(clientId: string): DynamicClientRecord | null {
    return this.data.dynamicClients[clientId] ?? null;
  }

  verifyDynamicClientSecret(clientId: string, clientSecret: string): boolean {
    const rec = this.data.dynamicClients[clientId];
    if (!rec) return false;
    return timingSafeEqualStr(sha256Hex(clientSecret), rec.secretHash);
  }

  // ---- Authorization codes (stored hashed, single-use) ----

  issueAuthCode(
    record: Omit<AuthCodeRecord, "expSec">,
    ttlSec: number,
    nowSec = Math.floor(Date.now() / 1000),
  ): string {
    this.purgeExpired(nowSec);
    const code = randomToken("mcp_code", 24);
    const hash = sha256Hex(code);
    this.data.codes[hash] = {
      ...record,
      expSec: nowSec + ttlSec,
    };
    this.saveToDisk();
    return code;
  }

  consumeAuthCode(
    code: string,
    nowSec = Math.floor(Date.now() / 1000),
  ): AuthCodeRecord | null {
    const hash = sha256Hex(code);
    const rec = this.data.codes[hash];
    if (!rec) return null;
    // Single-use: delete immediately regardless of expiry.
    delete this.data.codes[hash];
    this.saveToDisk();
    if (rec.expSec <= nowSec) {
      return null;
    }
    return rec;
  }

  // ---- Access & Refresh tokens (stored hashed) ----

  issueTokenPair(params: {
    clientId: string;
    scope: string;
    accessTtlSec: number;
    refreshTtlSec: number;
    familyId?: string;
    nowSec?: number;
  }): TokenIssueResult {
    const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
    const familyId = params.familyId ?? randomToken("fam", 12);
    const accessToken = randomToken("mcp_at", 32);
    const refreshToken = randomToken("mcp_rt", 32);

    this.data.accessTokens[sha256Hex(accessToken)] = {
      clientId: params.clientId,
      familyId,
      scope: params.scope,
      expSec: nowSec + params.accessTtlSec,
    };
    this.data.refreshTokens[sha256Hex(refreshToken)] = {
      clientId: params.clientId,
      familyId,
      scope: params.scope,
      expSec: nowSec + params.refreshTtlSec,
    };
    this.saveToDisk();

    return {
      accessToken,
      refreshToken,
      expiresIn: params.accessTtlSec,
      scope: params.scope,
      familyId,
    };
  }

  verifyAccessToken(
    token: string,
    nowSec = Math.floor(Date.now() / 1000),
  ): AccessTokenRecord | null {
    const hash = sha256Hex(token);
    const rec = this.data.accessTokens[hash];
    if (!rec) return null;
    if (rec.expSec <= nowSec) {
      delete this.data.accessTokens[hash];
      this.saveToDisk();
      return null;
    }
    return rec;
  }

  /**
   * Rotate a refresh token with a short grace window for transient client retries.
   * Reuse outside the grace window (or second reuse) revokes the entire token family.
   */
  rotateRefreshToken(params: {
    refreshToken: string;
    clientId: string;
    accessTtlSec: number;
    refreshTtlSec: number;
    graceSec: number;
    nowSec?: number;
  }):
    | { ok: true; result: TokenIssueResult }
    | { ok: false; reason: "invalid" | "reuse_detected"; familyId?: string } {
    const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
    const hash = sha256Hex(params.refreshToken);
    const rec = this.data.refreshTokens[hash];
    if (!rec || rec.clientId !== params.clientId || rec.expSec <= nowSec) {
      return { ok: false, reason: "invalid" };
    }

    if (rec.rotatedAtSec !== undefined) {
      const withinGrace =
        params.graceSec > 0 && nowSec - rec.rotatedAtSec <= params.graceSec;
      if (withinGrace && !rec.graceUsed) {
        rec.graceUsed = true;
        const result = this.issueTokenPair({
          clientId: rec.clientId,
          scope: rec.scope,
          accessTtlSec: params.accessTtlSec,
          refreshTtlSec: params.refreshTtlSec,
          familyId: rec.familyId,
          nowSec,
        });
        return { ok: true, result };
      }
      // Theft / replay detected: revoke entire family!
      this.revokeFamily(rec.familyId);
      return { ok: false, reason: "reuse_detected", familyId: rec.familyId };
    }

    // Mark current token rotated (kept until expSec to detect replays).
    rec.rotatedAtSec = nowSec;
    const result = this.issueTokenPair({
      clientId: rec.clientId,
      scope: rec.scope,
      accessTtlSec: params.accessTtlSec,
      refreshTtlSec: params.refreshTtlSec,
      familyId: rec.familyId,
      nowSec,
    });
    return { ok: true, result };
  }

  revokeFamily(familyId: string): void {
    let changed = false;
    for (const [h, rec] of Object.entries(this.data.accessTokens)) {
      if (rec.familyId === familyId) {
        delete this.data.accessTokens[h];
        changed = true;
      }
    }
    for (const [h, rec] of Object.entries(this.data.refreshTokens)) {
      if (rec.familyId === familyId) {
        delete this.data.refreshTokens[h];
        changed = true;
      }
    }
    if (changed) {
      this.saveToDisk();
    }
  }

  /**
   * RFC 7009 token revocation: revokes the token and its entire family if matched.
   */
  revokeToken(token: string): boolean {
    const hash = sha256Hex(token);
    const at = this.data.accessTokens[hash];
    if (at) {
      this.revokeFamily(at.familyId);
      return true;
    }
    const rt = this.data.refreshTokens[hash];
    if (rt) {
      this.revokeFamily(rt.familyId);
      return true;
    }
    return false;
  }

  revokeAll(): void {
    this.data = emptyStore();
    this.saveToDisk();
  }

  stats(): {
    dynamicClients: number;
    activeCodes: number;
    activeAccessTokens: number;
    activeRefreshTokens: number;
  } {
    this.purgeExpired();
    return {
      dynamicClients: Object.keys(this.data.dynamicClients).length,
      activeCodes: Object.keys(this.data.codes).length,
      activeAccessTokens: Object.keys(this.data.accessTokens).length,
      activeRefreshTokens: Object.keys(this.data.refreshTokens).length,
    };
  }
}
