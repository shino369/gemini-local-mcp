<#
.SYNOPSIS
  Live security smoke verification against a running gemini-local-mcp instance.
#>
param(
    [int]$Port = 8020,
    [string]$BaseUrl = ""
)

$ErrorActionPreference = "Stop"
if (-not $BaseUrl) { $BaseUrl = "http://127.0.0.1:$Port" }

$passed = 0
$failed = 0

function Assert-Status {
    param([string]$Name, [int]$Expected, [scriptblock]$Request)
    try {
        $resp = & $Request
        $code = [int]$resp.StatusCode
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $code = [int]$_.Exception.Response.StatusCode
        } else {
            throw
        }
    } catch {
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
            $code = [int]$_.Exception.Response.StatusCode
        } else {
            Write-Host "[FAIL] $Name - exception: $($_.Exception.Message)" -ForegroundColor Red
            $script:failed++
            return
        }
    }
    if ($code -eq $Expected) {
        Write-Host "[PASS] $Name (HTTP $code)" -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host "[FAIL] $Name - expected HTTP $Expected, got HTTP $code" -ForegroundColor Red
        $script:failed++
    }
}

# 1. Loopback listener check
$listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq $Port }
$nonLoopback = $listeners | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") }
if ($listeners -and -not $nonLoopback) {
    Write-Host "[PASS] Loopback-only listener on port $Port" -ForegroundColor Green
    $passed++
} else {
    Write-Host "[FAIL] Port $Port listener check failed (non-loopback or not listening)" -ForegroundColor Red
    $failed++
}

# 2. Health endpoint
Assert-Status "GET /healthz returns 200" 200 { Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/healthz" }

# 3. Unauthenticated /mcp rejected across POST, GET, DELETE
Assert-Status "Unauthenticated POST /mcp returns 401" 401 {
    Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$BaseUrl/mcp" -ContentType "application/json" -Body '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
}
Assert-Status "Unauthenticated GET /mcp returns 401" 401 {
    Invoke-WebRequest -UseBasicParsing -Method Get -Uri "$BaseUrl/mcp"
}
Assert-Status "Unauthenticated DELETE /mcp returns 401" 401 {
    Invoke-WebRequest -UseBasicParsing -Method Delete -Uri "$BaseUrl/mcp"
}

# 4. DCR disabled by default
Assert-Status "POST /oauth/register disabled (404)" 404 {
    Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$BaseUrl/oauth/register" -ContentType "application/json" -Body '{"redirect_uris":["https://evil.example/cb"]}'
}

# 5. DNS Rebinding / Evil Origin blocked
Assert-Status "Evil Origin header blocked (403)" 403 {
    Invoke-WebRequest -UseBasicParsing -Method Get -Uri "$BaseUrl/healthz" -Headers @{ Origin = "https://evil.example" }
}

# 6. Evil Host header blocked
Assert-Status "Evil Host header blocked (403)" 403 {
    Invoke-WebRequest -UseBasicParsing -Method Get -Uri "$BaseUrl/healthz" -Headers @{ Host = "evil.example" }
}

Write-Host ""
Write-Host "Summary: $passed passed, $failed failed."
if ($failed -gt 0) { exit 1 }
