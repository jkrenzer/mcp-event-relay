param([Parameter(Mandatory)][string]$TunnelLicense)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$outputs = Join-Path (Split-Path (Split-Path $root)) 'outputs'
$stage = Join-Path $PSScriptRoot 'staged'
if (Test-Path -LiteralPath $stage) { throw 'staged already exists. Move it aside or use the existing reviewed inputs.' }
$archive = Join-Path $outputs 'authplane-v0.2.4-verification/authserver_0.2.4_linux_amd64.tar.gz'
if ((Get-FileHash -LiteralPath $archive).Hash -ine '35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795') { throw 'Archive hash mismatch' }
$wheelhouse = Join-Path $outputs 'authplane-jose-linux-wheelhouse'
$haWheel = Join-Path $outputs 'ha-app-wheelhouse/websockets-16.0-py3-none-any.whl'
$null = Get-Item -LiteralPath $wheelhouse,$TunnelLicense,$haWheel
if ((Get-FileHash -LiteralPath $TunnelLicense).Hash -ine 'F4C1D7BA32EF5BCF5CF03E2EEFEC5825EBAFEDF50FA330A36700A49C605C1EF4') { throw 'Tagged tunnel license hash mismatch' }
New-Item -ItemType Directory -Path "$stage/event_relay","$stage/wheels","$stage/ha-wheels" | Out-Null
Get-ChildItem -LiteralPath "$root/event_relay" -Filter '*.py' -File | Copy-Item -Destination "$stage/event_relay"
Get-ChildItem -LiteralPath $wheelhouse -Filter '*.whl' -File | Copy-Item -Destination "$stage/wheels"
Copy-Item -LiteralPath "$root/tools/authplane-linux-cp314.lock",$archive -Destination $stage
Copy-Item -LiteralPath $TunnelLicense -Destination "$stage/tunnel-LICENSE"

Copy-Item -LiteralPath $haWheel,(Join-Path $root 'tools/ha-app-websockets.lock') -Destination "$stage/ha-wheels"
