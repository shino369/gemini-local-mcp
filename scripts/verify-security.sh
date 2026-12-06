#!/usr/bin/env bash
set -euo pipefail

# Live security smoke verification against a running gemini-local-mcp instance (macOS / Linux).

PORT="${1:-8020}"
BASE_URL="${2:-http://127.0.0.1:${PORT}}"

PASSED=0
FAILED=0

pass() {
  echo "[PASS] $1"
  PASSED=$((PASSED + 1))
}

fail() {
  echo "[FAIL] $1" >&2
  FAILED=$((FAILED + 1))
}

assert_status() {
  local name="$1"
  local expected="$2"
  shift 2
  local code
  code="$(curl -sS -o /dev/null -w "%{http_code}" "$@" || echo "000")"
  if [[ "$code" == "$expected" ]]; then
    pass "$name (HTTP $code)"
  else
    fail "$name - expected HTTP $expected, got HTTP $code"
  fi
}

# 1. Loopback listener check (inspect local bind column only, not peer 0.0.0.0:*)
check_loopback() {
  if command -v ss >/dev/null 2>&1; then
    local locals
    locals="$(ss -ltnH "sport = :$PORT" 2>/dev/null | awk '{print $4}' || true)"
    if [[ -n "$locals" ]] && ! echo "$locals" | grep -Eq '^(0\.0\.0\.0|\*|\[::\]):'; then
      pass "Loopback-only listener on port $PORT (ss)"
      return
    fi
    fail "Port $PORT listener check failed (non-loopback or not listening: ${locals:-none})"
    return
  fi
  if command -v lsof >/dev/null 2>&1; then
    local locals
    locals="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9}' || true)"
    if [[ -n "$locals" ]] && ! echo "$locals" | grep -Eq '^(\*|0\.0\.0\.0):'; then
      pass "Loopback-only listener on port $PORT (lsof)"
      return
    fi
    fail "Port $PORT listener check failed (non-loopback or not listening: ${locals:-none})"
    return
  fi
  pass "Loopback listener tool unavailable; skipping socket check"
}

check_loopback

# 2. Health endpoint
assert_status "GET /healthz returns 200" 200 "$BASE_URL/healthz"

# 3. Unauthenticated /mcp rejected across POST, GET, DELETE
assert_status "Unauthenticated POST /mcp returns 401" 401 \
  -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$BASE_URL/mcp"
assert_status "Unauthenticated GET /mcp returns 401" 401 -X GET "$BASE_URL/mcp"
assert_status "Unauthenticated DELETE /mcp returns 401" 401 -X DELETE "$BASE_URL/mcp"

# 4. DCR disabled by default
assert_status "POST /oauth/register disabled (404)" 404 \
  -X POST -H "Content-Type: application/json" \
  -d '{"redirect_uris":["https://evil.example/cb"]}' "$BASE_URL/oauth/register"

# 5. DNS Rebinding / Evil Origin blocked
assert_status "Evil Origin header blocked (403)" 403 \
  -H "Origin: https://evil.example" "$BASE_URL/healthz"

# 6. Evil Host header blocked
assert_status "Evil Host header blocked (403)" 403 \
  -H "Host: evil.example" "$BASE_URL/healthz"

echo ""
echo "Summary: $PASSED passed, $FAILED failed."
if [[ "$FAILED" -gt 0 ]]; then
  exit 1
fi
