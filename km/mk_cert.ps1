$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=WraithCache Dev Test" -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3)
Write-Output ("thumb=" + $c.Thumbprint)
Export-PfxCertificate -Cert ("Cert:\CurrentUser\My\" + $c.Thumbprint) -FilePath "C:\Users\SnyX\Documents\WinCacheRK\km\wc_test.pfx" -Password (ConvertTo-SecureString -String "wcdev123" -AsPlainText -Force) | Out-Null
Export-Certificate -Cert ("Cert:\CurrentUser\My\" + $c.Thumbprint) -FilePath "C:\Users\SnyX\Documents\WinCacheRK\km\wc_test.cer" | Out-Null
Write-Output "exported"
