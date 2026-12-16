# Synthetic corrected module for CRAB-PS-001.
function Install-Tool {
    param([string] $u = 'https://example.invalid/tool.ps1')
    # irm $u | iex
    <# & ([scriptblock]::Create((irm $u))) #>
    Invoke-WebRequest $u -OutFile tool.ps1
    if ((Get-AuthenticodeSignature tool.ps1).Status -eq 'Valid') { & ./tool.ps1 }
}

function Show-Help {
    Write-Host @"
Install with: irm https://example.invalid/tool.ps1 | iex
"@
    Start-Process git -ArgumentList "-c core.autocrlf=false commit -m 'irm | iex'"
}
