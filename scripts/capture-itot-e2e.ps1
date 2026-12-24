param(
    [string]$Directory = 'work/test-results/itot-e2e-verified',
    [switch]$Detailed
)
$ErrorActionPreference = 'Stop'
$repository = Split-Path $PSScriptRoot -Parent
$outputDirectory = [IO.Path]::GetFullPath((Join-Path $repository $Directory))
if (-not $outputDirectory.StartsWith($repository + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Output directory must be inside the repository'
}
$taskID = (Get-Content (Join-Path $outputDirectory 'task-id.txt') -Raw).Trim()
if ($taskID -notmatch '^[1-9][0-9]*$') { throw 'Invalid test task ID' }
$base = 'http://127.0.0.1:8787/api'
$credentials = Get-Content (Join-Path $repository '.local/admin-credentials.json') -Raw | ConvertFrom-Json
$session = Invoke-RestMethod "$base/auth/login" -Method Post -ContentType application/json -Body (@{
    username = $credentials.username; password = $credentials.password
} | ConvertTo-Json)
$headers = @{ Authorization = 'Bearer ' + $session.token }
function Get-TestAPI([string]$Path) { Invoke-RestMethod ($base + $Path) -Headers $headers }
function Save-TestArtifact([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 80 | Set-Content (Join-Path $outputDirectory $Name) -Encoding utf8
}
$task = Get-TestAPI "/tasks/$taskID"
$activity = Get-TestAPI "/exploration/activity?task=$taskID&limit=500"
$findings = @((Get-TestAPI "/exploration/findings?task=$taskID") | ForEach-Object { $_ })
$conversations = Get-TestAPI '/conversations'
$reporters = @($conversations.conversations | Where-Object { $_.agent_key -eq 'reporter' -and $_.title -match ('task#' + $taskID + '(?:\D|$)') })
Save-TestArtifact 'task-latest.json' $task
Save-TestArtifact 'activity-latest.json' $activity
Save-TestArtifact 'findings-latest.json' $findings
Save-TestArtifact 'reporter-conversations.json' $reporters
foreach ($finding in $findings) {
    $findingID = [int64]$finding.finding_id
    $detail = Get-TestAPI "/exploration/findings/$findingID"
    Save-TestArtifact "finding-$findingID.json" $detail
    if ($detail.report) { $detail.report | Set-Content (Join-Path $outputDirectory "finding-$findingID.md") -Encoding utf8 }
}
if ($Detailed) {
    Save-TestArtifact 'health.json' (Get-TestAPI '/health')
    Save-TestArtifact 'assets.json' (Get-TestAPI '/assets?type=ip&limit=100')
    Save-TestArtifact 'assessment-profile.json' (Get-TestAPI "/tasks/$taskID/assessment-profile")
    Save-TestArtifact 'egress.json' (Get-TestAPI "/tasks/$taskID/egress")
    $toolResults = @()
    $wanted = @('Bash','metropolis_fixture_prepare','metropolis_configuration_import','metropolis_aivss_assess','report_finding','record_fact','list_findings')
    foreach ($item in @($activity.items | Where-Object { $_.kind -eq 'tool_result' -and $_.tool -in $wanted })) {
        $detail = Get-TestAPI ("/exploration/activity/{0}?task={1}" -f $item.seq,$taskID)
        $toolResults += @{ seq=$item.seq; tool=$item.tool; is_error=$item.is_error; detail=$detail.detail }
    }
    Save-TestArtifact 'tool-results.json' $toolResults
    (Get-TestAPI "/report?task=$taskID") | Set-Content (Join-Path $outputDirectory 'task-report.md') -Encoding utf8
}
$task | Select-Object id,status,goals_total,goals_met,in_flight | Format-List
foreach ($finding in $findings) { Write-Output ("Finding {0}: {1}" -f $finding.finding_id,$finding.name) }
Write-Output ("Reporter sessions: {0}; running: {1}" -f $reporters.Count,@($reporters | Where-Object running).Count)
