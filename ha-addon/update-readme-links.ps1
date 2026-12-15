param([Parameter(Mandatory)][string]$RepositoryUrl, [switch]$Preview)
$ErrorActionPreference = 'Stop'
$uri = [Uri]$RepositoryUrl
if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or
    $uri.UserInfo -or $uri.Query -or $uri.AbsolutePath -in ('', '/')) {
    throw 'Use the exact HTTPS repository URL without credentials or a query.'
}
$bytes = [Text.Encoding]::UTF8.GetBytes($RepositoryUrl)
$hash = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($bytes)).ToLowerInvariant().Substring(0,8)
$url = [Uri]::EscapeDataString($RepositoryUrl)
$path = Join-Path (Split-Path $PSScriptRoot) 'README.md'
$text = [IO.File]::ReadAllText($path)
$markers = '(?s)<!-- HA-APP-LINKS:START -->.*?<!-- HA-APP-LINKS:END -->'
if ([regex]::Matches($text,$markers).Count -ne 1) { throw 'Expected one README link block' }
$links = @"
<!-- HA-APP-LINKS:START -->
[![Add the Event Relay repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=$url)
[![Open Event Relay to install](https://my.home-assistant.io/badges/supervisor_app.svg)](https://my.home-assistant.io/redirect/supervisor_app/?app=${hash}_event_relay&repository_url=$url)
<!-- HA-APP-LINKS:END -->
"@
if ($Preview) { $links; return }
[IO.File]::WriteAllText($path, [regex]::Replace($text,$markers,[System.Text.RegularExpressions.MatchEvaluator]{param($match) $links}))
