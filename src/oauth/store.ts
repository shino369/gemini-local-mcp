import crypto from "node:crypto";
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
  childAccessHash?: string;
  childRefreshHash?: string;
}

interface PersistedStore {
  version: 1;
  dynamicClients: Record<string, DynamicClientRecord>;
  codes: Record<string, AuthCodeRecord>;
  accessTokens: Record<string, AccessTokenRecord>;
  refreshTokens: Record<string, RefreshTokenRecord>;
}

const MAX_ACTIVE_TOKENS_PER_FAMILY = 8;

function emptyStore(): PersistedStore {
  return {
    version: 1,
    dynamicClients: {},
    codes: {},
    accessTokens: {},
    refreshTokens: {},
  };
}

function renameSyncWithRetry(src: string, dest: string): void {
  const maxAttempts = process.platform === "win32" ? 5 : 1;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      fs.renameSync(src, dest);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (attempt < maxAttempts && (code === "EPERM" || code === "EBUSY")) {
        // Brief busy-wait retry for transient Windows Defender / indexer file locks.
        const until = Date.now() + 20 * attempt;
        while (Date.now() < until) {
          // spin briefly
        }
        continue;
      }
      throw err;
    }
  }
}

export interface TokenIssueResult {
  accessToken: string;
  refreshToken: string;
  accessHash: string;
  refreshHash: string;
  expiresIn: number;
  scope: string;
  familyId: string;
}

export class OAuthTokenStore {
  private readonly filePath: string;
  private data: PersistedStore;
  private lastMtimeMs = -1;
  private lastSize = -1;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    this.data = this.loadFromDisk();
  }

  private loadFromDisk(): PersistedStore {
    try {
      const stat = fs.statSync(this.filePath);
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedStore>;
      this.lastMtimeMs = stat.mtimeMs;
      this.lastSize = stat.size;
      return {
        version: 1,
        dynamicClients: parsed.dynamicClients ?? {},
        codes: parsed.codes ?? {},
        accessTokens: parsed.accessTokens ?? {},
        refreshTokens: parsed.refreshTokens ?? {},
      };
    } catch {
      this.lastMtimeMs = -1;
      this.lastSize = -1;
      return emptyStore();
    }
  }

  /**
   * Reload store.json if modified externally (e.g. via CLI `revoke-all` or `rotate-secrets`)
   * so revocation takes effect immediately in a running server and is never overwritten.
   */
  syncFromDiskIfChanged(): void {
    try {
      const stat = fs.statSync(this.filePath);
      if (stat.mtimeMs !== this.lastMtimeMs || stat.size !== this.lastSize) {
        this.data = this.loadFromDisk();
      }
    } catch {
      if (this.lastMtimeMs !== -1) {
        // File was deleted externally -> treat as fully revoked.
        this.data = emptyStore();
        this.lastMtimeMs = -1;
        this.lastSize = -1;
      }
    }
  }

  private saveToDisk(): void {
    const suffix = `${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
    const tmp = `${this.filePath}.tmp.${suffix}`;
    const payload = JSON.stringify(this.data, null, 2);
    try {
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
      renameSyncWithRetry(tmp, this.filePath);
      try {
        fs.chmodSync(this.filePath, 0o600);
      } catch {
        // Windows relies on parent folder NTFS ACL.
      }
      const stat = fs.statSync(this.filePath);
      this.lastMtimeMs = stat.mtimeMs;
      this.lastSize = stat.size;
    } catch (err) {
      try {
        if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
      } catch {
        // ignore cleanup failure
      }
      throw err;
    }
  }

  private purgeExpiredInMemory(nowSec: number): boolean {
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
    return changed;
  }

  purgeExpired(nowSec = Math.floor(Date.now() / 1000)): boolean {
    this.syncFromDiskIfChanged();
    const changed = this.purgeExpiredInMemory(nowSec);
    if (changed) {
      this.saveToDisk();
    }
    return changed;
  }

  private capFamilyTokens(familyId: string): void {
    const familyAccess = Object.entries(this.data.accessTokens)
      .filter(([, rec]) => rec.familyId === familyId)
      .sort((a, b) => a[1].expSec - b[1].expSec);
    while (familyAccess.length > MAX_ACTIVE_TOKENS_PER_FAMILY) {
      const [oldestHash] = familyAccess.shift()!;
      delete this.data.accessTokens[oldestHash];
    }

    const familyRefresh = Object.entries(this.data.refreshTokens)
      .filter(([, rec]) => rec.familyId === familyId)
      .sort((a, b) => a[1].expSec - b[1].expSec);
    while (familyRefresh.length > MAX_ACTIVE_TOKENS_PER_FAMILY) {
      const [oldestHash] = familyRefresh.shift()!;
      delete this.data.refreshTokens[oldestHash];
    }
  }

  // ---- Dynamic clients ----

  registerDynamicClient(params: {
    redirectUris: string[];
    clientName: string;
    maxClients: number;
    nowSec?: number;
  }): { clientId: string; clientSecret: string } | null {
    const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
    this.syncFromDiskIfChanged();
    this.purgeExpiredInMemory(nowSec);

    const existingCount = Object.keys(this.data.dynamicClients).length;
    if (existingCount >= params.maxClients) {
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
    this.syncFromDiskIfChanged();
    return Object.hasOwn(this.data.dynamicClients, clientId)
      ? this.data.dynamicClients[clientId]!
      : null;
  }

  verifyDynamicClientSecret(clientId: string, clientSecret: string): boolean {
    this.syncFromDiskIfChanged();
    const rec = Object.hasOwn(this.data.dynamicClients, clientId)
      ? this.data.dynamicClients[clientId]
      : undefined;
    if (!rec) return false;
    return timingSafeEqualStr(sha256Hex(clientSecret), rec.secretHash);
  }

  // ---- Authorization codes (stored hashed, single-use) ----

  issueAuthCode(
    record: Omit<AuthCodeRecord, "expSec">,
    ttlSec: number,
    nowSec = Math.floor(Date.now() / 1000),
  ): string {
    this.syncFromDiskIfChanged();
    this.purgeExpiredInMemory(nowSec);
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
    this.syncFromDiskIfChanged();
    const hash = sha256Hex(code);
    const rec = Object.hasOwn(this.data.codes, hash)
      ? this.data.codes[hash]
      : undefined;
    if (!rec) return null;
    delete this.data.codes[hash];
    this.saveToDisk();
    if (rec.expSec <= nowSec) {
      return null;
    }
    return rec;
  }

  // ---- Access & Refresh tokens (stored hashed) ----

  private mintTokenPairInMemory(params: {
    clientId: string;
    scope: string;
    accessTtlSec: number;
    refreshTtlSec: number;
    familyId: string;
    nowSec: number;
  }): TokenIssueResult {
    const accessToken = randomToken("mcp_at", 32);
    const refreshToken = randomToken("mcp_rt", 32);
    const accessHash = sha256Hex(accessToken);
    const refreshHash = sha256Hex(refreshToken);

    this.data.accessTokens[accessHash] = {
      clientId: params.clientId,
      familyId: params.familyId,
      scope: params.scope,
      expSec: params.nowSec + params.accessTtlSec,
    };
    this.data.refreshTokens[refreshHash] = {
      clientId: params.clientId,
      familyId: params.familyId,
      scope: params.scope,
      expSec: params.nowSec + params.refreshTtlSec,
    };
    this.capFamilyTokens(params.familyId);

    return {
      accessToken,
      refreshToken,
      accessHash,
      refreshHash,
      expiresIn: params.accessTtlSec,
      scope: params.scope,
      familyId: params.familyId,
    };
  }

  issueTokenPair(params: {
    clientId: string;
    scope: string;
    accessTtlSec: number;
    refreshTtlSec: number;
    familyId?: string;
    nowSec?: number;
  }): TokenIssueResult {
    const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
    this.syncFromDiskIfChanged();
    this.purgeExpiredInMemory(nowSec);
    const familyId = params.familyId ?? randomToken("fam", 12);
    const result = this.mintTokenPairInMemory({
      clientId: params.clientId,
      scope: params.scope,
      accessTtlSec: params.accessTtlSec,
      refreshTtlSec: params.refreshTtlSec,
      familyId,
      nowSec,
    });
    this.saveToDisk();
    return result;
  }

  verifyAccessToken(
    token: string,
    nowSec = Math.floor(Date.now() / 1000),
  ): AccessTokenRecord | null {
    this.syncFromDiskIfChanged();
    const hash = sha256Hex(token);
    const rec = Object.hasOwn(this.data.accessTokens, hash)
      ? this.data.accessTokens[hash]
      : undefined;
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
   * On a grace-window retry, the previously minted child pair is invalidated first
   * (so a stolen token cannot fork a parallel live chain). Any replay outside grace
   * or after the single grace retry revokes the entire token family.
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
    this.syncFromDiskIfChanged();
    this.purgeExpiredInMemory(nowSec);

    const hash = sha256Hex(params.refreshToken);
    const rec = Object.hasOwn(this.data.refreshTokens, hash)
      ? this.data.refreshTokens[hash]
      : undefined;
    if (!rec || rec.clientId !== params.clientId || rec.expSec <= nowSec) {
      return { ok: false, reason: "invalid" };
    }

    if (rec.rotatedAtSec !== undefined) {
      const withinGrace =
        params.graceSec > 0 && nowSec - rec.rotatedAtSec <= params.graceSec;
      const prevChild =
        rec.childRefreshHash &&
        Object.hasOwn(this.data.refreshTokens, rec.childRefreshHash)
          ? this.data.refreshTokens[rec.childRefreshHash]
          : undefined;
      // Grace retry only applies if the client never used the previously minted child;
      // if the child has already been rotated, replaying the parent is token theft.
      const childUnused =
        prevChild !== undefined && prevChild.rotatedAtSec === undefined;
      if (withinGrace && !rec.graceUsed && childUnused) {
        // Invalidate the previously issued child access token and mark its refresh
        // token as an already-spent tombstone so presenting the superseded child
        // triggers reuse_detected and revokes the entire family.
        if (rec.childAccessHash) {
          delete this.data.accessTokens[rec.childAccessHash];
        }
        prevChild.rotatedAtSec = 0;
        prevChild.graceUsed = true;
        rec.graceUsed = true;
        const result = this.mintTokenPairInMemory({
          clientId: rec.clientId,
          scope: rec.scope,
          accessTtlSec: params.accessTtlSec,
          refreshTtlSec: params.refreshTtlSec,
          familyId: rec.familyId,
          nowSec,
        });
        rec.childAccessHash = result.accessHash;
        rec.childRefreshHash = result.refreshHash;
        this.saveToDisk();
        return { ok: true, result };
      }
      this.revokeFamily(rec.familyId);
      return { ok: false, reason: "reuse_detected", familyId: rec.familyId };
    }

    rec.rotatedAtSec = nowSec;
    const result = this.mintTokenPairInMemory({
      clientId: rec.clientId,
      scope: rec.scope,
      accessTtlSec: params.accessTtlSec,
      refreshTtlSec: params.refreshTtlSec,
      familyId: rec.familyId,
      nowSec,
    });
    rec.childAccessHash = result.accessHash;
    rec.childRefreshHash = result.refreshHash;
    this.saveToDisk();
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
   * RFC 7009 token revocation scoped to the authenticated clientId.
   */
  revokeToken(token: string, clientId?: string): boolean {
    this.syncFromDiskIfChanged();
    const hash = sha256Hex(token);
    const at = Object.hasOwn(this.data.accessTokens, hash)
      ? this.data.accessTokens[hash]
      : undefined;
    if (at && (!clientId || at.clientId === clientId)) {
      this.revokeFamily(at.familyId);
      return true;
    }
    const rt = Object.hasOwn(this.data.refreshTokens, hash)
      ? this.data.refreshTokens[hash]
      : undefined;
    if (rt && (!clientId || rt.clientId === clientId)) {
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
