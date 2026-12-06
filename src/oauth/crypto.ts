import crypto from "node:crypto";

export function randomToken(prefix: string, bytes = 32): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString("base64url")}`;
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function pkceS256(codeVerifier: string): string {
  return crypto
    .createHash("sha256")
    .update(codeVerifier, "ascii")
    .digest("base64url");
}

export function isValidPkceVerifier(verifier: string): boolean {
  // RFC 7636 section 4.1: 43..128 chars from [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
  return /^[A-Za-z0-9\-._~]{43,128}$/.test(verifier);
}

/**
 * Constant-time equality over UTF-8 bytes (handles non-ASCII safely without throwing).
 */
export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    // Compare dummy equal-length buffers to avoid short-circuit timing leaks.
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hmacHex(secret: string, message: string): string {
  return crypto
    .createHmac("sha256", secret)
    .update(message, "utf8")
    .digest("hex");
}

export function createOwnerCookieValue(
  cookieSecret: string,
  ttlSec: number,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const exp = nowSec + ttlSec;
  const sig = hmacHex(cookieSecret, `owner:${exp}`);
  return `${exp}.${sig}`;
}

export function verifyOwnerCookieValue(
  rawCookieVal: string | null | undefined,
  cookieSecret: string,
  nowSec = Math.floor(Date.now() / 1000),
): string | null {
  if (!rawCookieVal) return null;
  const dot = rawCookieVal.indexOf(".");
  if (dot <= 0) return null;
  const expStr = rawCookieVal.slice(0, dot);
  const sig = rawCookieVal.slice(dot + 1);
  if (!/^\d+$/.test(expStr) || !/^[0-9a-f]{64}$/.test(sig)) return null;
  const exp = Number(expStr);
  if (exp < nowSec) return null;
  const expected = hmacHex(cookieSecret, `owner:${exp}`);
  return timingSafeEqualStr(sig, expected) ? rawCookieVal : null;
}

export function createCsrfToken(
  cookieSecret: string,
  cookieVal: string | null,
  clientId: string,
  redirectUri: string,
  ttlSec = 900,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const exp = nowSec + ttlSec;
  const nonce = crypto.randomBytes(16).toString("base64url");
  const binding = cookieVal ? sha256Hex(cookieVal) : "";
  const payload = JSON.stringify([
    "csrf-v2",
    exp,
    nonce,
    binding,
    clientId,
    redirectUri,
  ]);
  const sig = hmacHex(cookieSecret, payload);
  return `${exp}.${nonce}.${sig}`;
}

export function verifyCsrfToken(
  token: string | null | undefined,
  cookieSecret: string,
  cookieVal: string | null,
  clientId: string,
  redirectUri: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts as [string, string, string];
  if (!/^\d+$/.test(expStr) || !nonce || !/^[0-9a-f]{64}$/.test(sig))
    return false;
  const exp = Number(expStr);
  if (exp < nowSec) return false;
  const binding = cookieVal ? sha256Hex(cookieVal) : "";
  const payload = JSON.stringify([
    "csrf-v2",
    exp,
    nonce,
    binding,
    clientId,
    redirectUri,
  ]);
  const expected = hmacHex(cookieSecret, payload);
  return timingSafeEqualStr(sig, expected);
}
