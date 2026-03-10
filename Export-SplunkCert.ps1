param (
    [Parameter()][ValidateNotNullOrEmpty()][string]$hostName = $env:COMPUTERNAME.ToUpper(),
    [Parameter()][ValidateNotNullOrEmpty()][string]$domainName = $env:USERDNSDOMAIN,
    [Parameter()][ValidateNotNullOrEmpty()][string]$certSubject = "CN=$hostName.$domainName",
    [Parameter()][ValidateNotNullOrEmpty()][string]$binPath = "C:\Program Files\SplunkUniversalForwarder\bin",
    [Parameter()][ValidateNotNullOrEmpty()][SecureString]$certPass,
    [Parameter()][ValidateNotNullOrEmpty()][string]$certStore = "Cert:\LocalMachine\My",
    [Parameter()][ValidateNotNullOrEmpty()][string]$certPath = (Get-Location).Path,
    [Parameter()][string]$Thumbprint = ""
)

$netsModuleManifest = Join-Path $PSScriptRoot "..\nets_module\NETS.psd1"
if (-not (Test-Path $netsModuleManifest)) {
    throw "NETS module manifest not found at: $netsModuleManifest"
}
Import-Module $netsModuleManifest -Force -ErrorAction Stop

# Check for Az module and install if missing
Check-AzModule

# Prompt if necessary
$keyVaulttoken = Invoke-RestMethod -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.usgovcloudapi.net' -Method GET -Headers @{Metadata = "true" }
$headers = @{"Authorization" = "Bearer $($keyVaulttoken.access_token)" }
try {
    $KeyVaultSecret = Invoke-RestMethod -Uri https://idc-kv-test.vault.usgovcloudapi.net/secrets/SplunkCertPass/2640ee5e59334d3ea962dce839318e7d?api-version=7.1 -Headers $headers
    $certPass = ConvertTo-SecureString $KeyVaultSecret.value -AsPlainText -Force
}
catch {
    Write-Warning "Failed to import certificate password. Executing fallback logic..."
    if (-not $certPass) {
        $certPass = Read-Host -Prompt "Enter a password for the private key" -AsSecureString
    }
}

# Convert SecureString for use
$plainPass = ConvertTo-PlainText $certPass

# Define file names
$pfxFile = "$certPath\$hostName`_Splunk.pfx"
$keyFile = "$certPath\$hostName`_Splunk.key"
$pemFile = "$certPath\$hostName`_Splunk.pem"
$combined = "$certPath\$hostName`_Splunk2.pem"

# Create certificate path if it doesn't exist
if (!(Test-Path $certPath)) {
    New-Item -ItemType Directory -Path $certPath | Out-Null
}

if (-not $Thumbprint) {
    # Find the certificate by Subject
    $cert = Get-ChildItem -Path $certStore | Where-Object { $_.Subject -eq $certSubject } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        throw "Could not find a certificate matching subject '$certSubject' in store '$certStore'. Please provide -Thumbprint explicitly."
    }
    $Thumbprint = $cert.Thumbprint
    Write-Host "Found certificate with Thumbprint: $Thumbprint"
}

# Export PFX
Get-ChildItem -Path $certStore | Where-Object { $_.Thumbprint -eq $Thumbprint } |
Export-PfxCertificate -FilePath $pfxFile -Password $certPass

# Convert to PEM and Key
& "$binPath\openssl.exe" pkcs12 -in $pfxFile -passin pass:$plainPass -clcerts -nokeys -out $pemFile
& "$binPath\openssl.exe" pkcs12 -in $pfxFile -passin pass:$plainPass -nocerts -out $keyFile -passout pass:$plainPass

# Remove unnecessary headers in PEM files
foreach ($file in @($pemFile, $keyFile)) {
    if (Test-Path $file) {
        $content = Get-Content $file
        $start = ($content | Select-String "-----BEGIN").LineNumber
        if ($start) {
            $cleaned = $content | Select-Object -Skip ($start - 1)
            Set-Content -Path $file -Value $cleaned
        }
        else {
            Write-Host "Header not found in $file."
        }
    }
    else {
        Write-Warning "File not found: $file"
    }
}

# Combine PEM and key
Set-Content -Path $combined -Value (Get-Content $pemFile)
Add-Content -Path $combined -Value (Get-Content $keyFile)

# Remove Files
Remove-Item -Path "$certPath\$hostName`_Splunk.pfx" -Force -ErrorAction SilentlyContinue

Write-Host "PEM file successfully created at: $combined"
