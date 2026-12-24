param(
    [string]$OutDir = $PSScriptRoot,
    [string]$Password = "wcdev123",
    [string]$Subject = "CN=WraithCache Dev Test"
)
$ErrorActionPreference = "Stop"
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3)
Write-Output ("thumb=" + $c.Thumbprint)
$pfx = Join-Path $OutDir "wc_test.pfx"
$cer = Join-Path $OutDir "wc_test.cer"
Export-PfxCertificate -Cert ("Cert:\CurrentUser\My\" + $c.Thumbprint) -FilePath $pfx -Password (ConvertTo-SecureString -String $Password -AsPlainText -Force) | Out-Null
Export-Certificate -Cert ("Cert:\CurrentUser\My\" + $c.Thumbprint) -FilePath $cer | Out-Null
Write-Output "exported $pfx $cer"
