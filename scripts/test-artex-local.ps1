param(
    [string]$ArtexPath = (Join-Path $PSScriptRoot '..'),
    [string]$RuntimePath = (Join-Path $PSScriptRoot '..\.local\artex-runtime')
)
$ErrorActionPreference = 'Stop'
$goExecutable = Join-Path $RuntimePath 'go\bin\go.exe'
if (-not (Test-Path -LiteralPath $goExecutable)) { throw "Missing Go toolchain at $goExecutable" }
$env:GOCACHE = Join-Path $RuntimePath 'gocache'
$env:GOMODCACHE = Join-Path $RuntimePath 'gomodcache'
Push-Location $ArtexPath
try {
    & $goExecutable test ./llmpolicy ./evidence ./llmrec
    if ($LASTEXITCODE -ne 0) { throw 'Backend checks failed.' }
    Push-Location web
    try {
        node --test scripts/auth.test.mjs src/lib/openai-compatible.test.mjs
        if ($LASTEXITCODE -ne 0) { throw 'Authentication/provider checks failed.' }
        node --import ./scripts/register-alias.mjs --test src/lib/scope-approval.test.mjs src/lib/coverage-frontier.test.mjs src/lib/task-egress-view.test.mjs src/lib/finding-report.test.mjs
        if ($LASTEXITCODE -ne 0) { throw 'Scope/coverage/report checks failed.' }
    } finally { Pop-Location }
} finally { Pop-Location }

