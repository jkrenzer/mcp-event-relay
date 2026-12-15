$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$target = Join-Path $PSScriptRoot 'relay-src'
$files = @(Get-ChildItem -LiteralPath (Join-Path $root 'event_relay') -File -Filter '*.py')
if (-not $files) { throw 'Relay source is missing' }
$existing = @(Get-ChildItem -LiteralPath $target -File -Filter '*.py')
if (@($existing | Where-Object { $_.Name -notin $files.Name }).Count) {
    throw 'Remove stale snapshot files after review before refreshing.'
}
$files | Copy-Item -Destination $target -Force
