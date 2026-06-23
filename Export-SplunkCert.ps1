<#
.SYNOPSIS
    Exports a certificate from the local store in PEM format for Splunk use.

.DESCRIPTION
    This script exports a certificate (identified by thumbprint or Subject Alternative Name) from the Windows 
    certificate store and converts it to a combined PEM file (certificate + private key) compatible with Splunk 
    and Splunk Universal Forwarder.
    
    The script searches for certificates by:
    - Friendly name matching "5318008" by default
    - SAN (Subject Alternative Name) containing the hostname.fqdn
    - Issued by the local Certificate Authority (detected via certutil)
    - Private key marked as exportable
    
    Uses the local Export-PfxToPem helper to handle certificate conversion, supporting both
    RSA and ECC/ECDSA keys.

.PARAMETER hostName
    The hostname to use in certificate search (SAN lookup). Defaults to the local computer name.

.PARAMETER domainName
    The domain name to use in certificate search (fqdn = hostname.domainName). Defaults to the current user's DNS domain.

.PARAMETER certPass
    A SecureString containing the password for the PFX and private key. If omitted, the script tries to fetch
    it from Azure Key Vault using Managed Identity or prompts interactively.

.PARAMETER ExportUnencryptedKey
    Optional. Exports the private key PEM without encryption. The PFX export still requires and uses certPass.

.PARAMETER certStore
    The certificate store path to search. Defaults to "Cert:\LocalMachine\My".

.PARAMETER certPath
    The local directory where the exported combined PEM file will be saved. Defaults to the current location.

.PARAMETER Thumbprint
    Optional. Explicit thumbprint of the certificate to export. If provided, bypasses SAN/CA/exportable checks 
    and exports that specific certificate directly.

.PARAMETER CAName
    Optional. The CA (Certificate Authority) name to match against certificate issuer. 
    If not specified, attempts to auto-detect from certutil -dump output.

.PARAMETER friendlyName
    The friendly name required during automatic certificate search. Defaults to "5318008".

.PARAMETER KeepCertificate
    Do not delete the certificate from the Windows certificate store after a successful export.
    By default, the exported certificate is deleted from the configured store.

.EXAMPLE
    .\Export-SplunkCert.ps1 -certPath "C:\Splunk\etc\auth" -certPass (Read-Host -AsSecureString)
    Searches for a certificate with friendly name "5318008", current hostname in SAN, and the local CA;
    exports it to PEM and removes it from the Windows certificate store.

.EXAMPLE
    .\Export-SplunkCert.ps1 -Thumbprint "ABC123DEF..." -certPass (Read-Host -AsSecureString) -certPath "C:\SplunkCerts" -KeepCertificate
    Exports the specified certificate by thumbprint without deleting it from the Windows certificate store.
#>
param (
    [Parameter()][ValidateNotNullOrEmpty()][string]$hostName = $env:COMPUTERNAME.ToUpper(),
    [Parameter()][ValidateNotNullOrEmpty()][string]$domainName = $env:USERDNSDOMAIN,
    [Parameter()][ValidateNotNullOrEmpty()][SecureString]$certPass,
    [Parameter()][ValidateNotNullOrEmpty()][string]$certStore = "Cert:\LocalMachine\My",
    [Parameter()][ValidateNotNullOrEmpty()][string]$certPath = (Get-Location).Path,
    [Parameter()][string]$Thumbprint = "",
    [Parameter()][string]$CAName = "",
    [Parameter()][switch]$ExportUnencryptedKey,
    [Parameter()][ValidateNotNullOrEmpty()][string]$friendlyName = "5318008",
    [Parameter()][Alias('DoNotDeleteCertificate')][switch]$KeepCertificate
)

function Test-BlankSecureString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [SecureString]$SecureString
    )

    return ($SecureString.Length -eq 0)
}

# Import local CertTool helpers.
$certToolHelperPath = Join-Path $PSScriptRoot "CertTool.Helpers.psm1"
Import-Module $certToolHelperPath -Force -ErrorAction Stop

# Validate that all local helper commands used by this script are available.
$requiredLocalCommands = @(
    'Test-AzModule',
    'Export-PfxToPem'
)

$missingLocalCommands = @(
    $requiredLocalCommands | Where-Object {
        -not (Get-Command -Name $_ -ErrorAction SilentlyContinue)
    }
)

if ($missingLocalCommands.Count -gt 0) {
    Write-Error "CertTool helper module is missing required command(s): $($missingLocalCommands -join ', ')."
    exit 1
}

function Resolve-OpenSslPath {
    [CmdletBinding()]
    param()

    $defaultOpenSslPaths = @(
        'D:\splunk\bin\openssl.exe',
        'C:\Program Files\SplunkUniversalForwarder\bin\openssl.exe'
    )

    foreach ($openSslPath in $defaultOpenSslPaths) {
        if (Test-Path -Path $openSslPath -PathType Leaf) {
            return $openSslPath
        }
    }

    return $null
}

function Invoke-OpenSslPkcs12 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$OpenSslPath,

        [Parameter(Mandatory=$true)]
        [string[]]$Arguments
    )

    $output = & $OpenSslPath @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL failed with exit code $LASTEXITCODE`: $($output -join [Environment]::NewLine)"
    }
}

# Check if Az module is available for Key Vault integration
$azAvailable = Test-AzModule -Quiet

# Attempt to fetch certificate password from Azure Key Vault using Managed Identity if not provided.
$certPassProvided = $PSBoundParameters.ContainsKey('certPass')
if (-not $certPassProvided) {
    if ($azAvailable) {
        try {
            Write-Host "Attempting to fetch certificate password from Azure Key Vault..."
            $keyVaulttoken = Invoke-RestMethod -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.usgovcloudapi.net' -Method GET -Headers @{Metadata = "true" } -TimeoutSec 5
            $headers = @{"Authorization" = "Bearer $($keyVaulttoken.access_token)" }
            # Hardcoded Key Vault reference: idc-kv-test/SplunkCertPass
            $KeyVaultSecret = Invoke-RestMethod -Uri 'https://idc-kv-test.vault.usgovcloudapi.net/secrets/SplunkCertPass/2640ee5e59334d3ea962dce839318e7d?api-version=7.1' -Headers $headers -TimeoutSec 5
            $certPass = ConvertTo-SecureString $KeyVaultSecret.value -AsPlainText -Force
            Write-Host "Certificate password retrieved from Key Vault." -ForegroundColor Green
        }
        catch {
            Write-Warning "Failed to fetch certificate password from Key Vault. Falling back to interactive prompt."
            $certPass = Read-Host -Prompt "Enter a password for the private key" -AsSecureString
        }
    }
    else {
        Write-Host "Azure module not available. Prompting for certificate password..." -ForegroundColor Yellow
        $certPass = Read-Host -Prompt "Enter a password for the private key" -AsSecureString
    }
}

if (Test-BlankSecureString -SecureString $certPass) {
    throw "Certificate password cannot be blank. Provide a password for PFX export; use -ExportUnencryptedKey only to export the private key PEM unencrypted."
}

if ($ExportUnencryptedKey) {
    Write-Host "ExportUnencryptedKey specified; exporting unencrypted private key PEM." -ForegroundColor Yellow
}

# Auto-detect CA name from certutil if not provided
if (-not $CAName) {
    try {
        $caLine = certutil -dump 2>$null | Select-String 'Name:\s+(.+)' | Select-Object -First 1
        if ($caLine -and $caLine.Matches) {
            # Strip surrounding quotes; certutil may return "SERVER\CA-NAME" — use only the CA name portion
            $raw = $caLine.Matches[0].Groups[1].Value.Trim().Trim('"')
            $CAName = if ($raw -match '\\(.+)$') { $Matches[1].Trim() } else { $raw }
            Write-Verbose "Detected CA name: '$CAName'"
        }
    }
    catch {
        Write-Warning "Failed to detect CA name via certutil. Certificate issuer matching will be limited."
    }
}

# Define combined output file name
$combined = Join-Path -Path $certPath -ChildPath "$hostName`_Splunk.pem"

# Create certificate path if it doesn't exist
if (!(Test-Path $certPath)) {
    New-Item -ItemType Directory -Path $certPath -Force | Out-Null
}

# Build the SAN string to search for (hostname.domainName format)
$sanHostname = "$hostName.$domainName"
Write-Verbose "Searching for certificate with SAN: dns=$sanHostname"
Write-Verbose "Searching for certificate issued by CA: $CAName"
Write-Verbose "Searching for certificate with friendly name: $friendlyName"
Write-Verbose "Searching for certificate with exportable private key"
Write-Verbose "Certificate store: $certStore"

if (-not $Thumbprint) {
    # Find the certificate by friendly name, SAN, CA issuer, and exportable private key
    $allCerts = @(Get-ChildItem -Path $certStore -ErrorAction SilentlyContinue | 
        Where-Object { $_.HasPrivateKey })
    
    if (-not $allCerts) {
        throw "No certificates with private keys found in store '$certStore'"
    }
    
    Write-Verbose "Found $($allCerts.Count) certificate(s) with private keys in store"
    
    $cert = $null
    foreach ($c in $allCerts) {
        Write-Verbose "Checking certificate: Subject=$($c.Subject), Thumbprint=$($c.Thumbprint)"

        if ($c.FriendlyName -ine $friendlyName) {
            Write-Verbose "  - Friendly name does not match. Expected: $friendlyName. Actual: $($c.FriendlyName)"
            Write-Host "    FAILS friendly name check. Expected: $friendlyName. Actual: $($c.FriendlyName)" -ForegroundColor DarkYellow
            continue
        }
        Write-Verbose "  - Friendly name matches: $friendlyName"
        
        # Check if SAN extension contains the hostname
        $sanExtension = $c.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
        if (-not $sanExtension) {
            Write-Verbose "  - No SAN extension found, skipping"
            continue
        }
        
        # Parse SAN extension to check for dns=$sanHostname (case-insensitive)
        $sanValue = $sanExtension.Format($false)
        # Match either the FQDN or just the hostname within DNS Name entries
        $sanMatches = [regex]::Matches($sanValue, "DNS Name=([^,\r\n]+)", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $foundSAN = $false
        foreach ($sanMatch in $sanMatches) {
            $san = $sanMatch.Groups[1].Value.Trim()
            if ($san -ieq $sanHostname -or $san -ieq $hostName) {
                $foundSAN = $true
                Write-Verbose "  - SAN match: $san"
                break
            }
        }
        if (-not $foundSAN) {
            Write-Verbose "  - SAN does not contain $sanHostname or $hostName. SANs: $sanValue"
            Write-Host "    FAILS SAN check. Looking for: $sanHostname or $hostName. SANs: $sanValue" -ForegroundColor DarkYellow
            continue
        }
        
        # Check if issued by the local CA (if CAName was detected)
        if ($CAName) {
            if ($c.Issuer -notmatch [regex]::Escape($CAName)) {
                Write-Verbose "  - Issuer does not match CA: Issuer=$($c.Issuer)"
                Write-Host "    FAILS CA check. Expected: $CAName. Issuer: $($c.Issuer)" -ForegroundColor DarkYellow
                continue
            }
            Write-Verbose "  - Issuer matches CA: $CAName"
        }
        else {
            Write-Verbose "  - CA name not detected; skipping issuer check"
        }
        
        # Verify private key is exportable
        # Note: The export to PFX will fail if the key isn't actually exportable,
        # so we just do a basic check here. The export process is the real validation.
        try {
            # Basic check: ensure the certificate has a usable private key
            if ($null -eq $c.PrivateKey -and $null -eq $c.GetRSAPrivateKey() -and $null -eq $c.GetECDsaPrivateKey()) {
                Write-Verbose "  - Private key not available"
                Write-Host "    FAILS exportable key check: No private key available" -ForegroundColor DarkYellow
                continue
            }
            Write-Verbose "  - Private key is available"
        }
        catch {
            Write-Verbose "  - Error checking private key: $($_.Exception.Message)"
            Write-Host "    FAILS exportable key check. Error: $($_.Exception.Message)" -ForegroundColor DarkYellow
            continue
        }
        
        # Found a matching certificate
        $cert = $c
        Write-Verbose "  [OK] Certificate matches all criteria"
        break
    }
    
    if (-not $cert) {
        $certCount = $allCerts.Count
        throw "Could not find a certificate in store '$certStore' matching ALL criteria:`n" +
              "  - Friendly name: $friendlyName`n" +
              "  - SAN contains: dns=$sanHostname`n" +
              "  - Issued by: $CAName`n" +
              "  - Private key exportable`n" +
              "Please verify the certificate setup or provide -Thumbprint explicitly.`n" +
              "Found $certCount certificate(s) with private keys; none matched all criteria."
    }
    
    $Thumbprint = $cert.Thumbprint
    Write-Host "Found certificate with Thumbprint: $Thumbprint" -ForegroundColor Green
    Write-Host "Subject: $($cert.Subject)" -ForegroundColor Green
    Write-Host "Issued by: $($cert.Issuer)" -ForegroundColor Green
}

# Get the certificate by thumbprint for export
$certToExport = Get-ChildItem -Path $certStore | Where-Object { $_.Thumbprint -eq $Thumbprint } | 
    Select-Object -First 1

if (-not $certToExport) {
    throw "Certificate with thumbprint '$Thumbprint' not found in store '$certStore'"
}

# Create temporary directory for PEM files
$tempDir = Join-Path -Path $env:TEMP -ChildPath "splunk_cert_$([System.Guid]::NewGuid())"
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    # Create temporary PFX file for Export-PfxToPem
    $tempPfxPath = Join-Path -Path $tempDir -ChildPath "temp.pfx"
    $tempKeyPath = Join-Path -Path $tempDir -ChildPath "temp.key.pem"
    $tempCertPath = Join-Path -Path $tempDir -ChildPath "temp.cert.pem"
    
    Write-Verbose "Exporting certificate to temporary PFX: $tempPfxPath"
    $certToExport | Export-PfxCertificate -FilePath $tempPfxPath -Password $certPass -Force | Out-Null

    $openSslPath = Resolve-OpenSslPath
    if ($openSslPath) {
        Write-Host "Using OpenSSL conversion: $openSslPath" -ForegroundColor Green
        Write-Verbose "Converting PFX to PEM format using OpenSSL..."

        $BSTR = [IntPtr]::Zero
        try {
            $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($certPass)
            $plainCertPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)

            $previousPfxPass = $env:CERTTOOL_OPENSSL_PFX_PASS
            $previousKeyPass = $env:CERTTOOL_OPENSSL_KEY_PASS
            $env:CERTTOOL_OPENSSL_PFX_PASS = $plainCertPass
            if (-not $ExportUnencryptedKey) {
                $env:CERTTOOL_OPENSSL_KEY_PASS = $plainCertPass
            }

            Invoke-OpenSslPkcs12 -OpenSslPath $openSslPath -Arguments @(
                'pkcs12',
                '-in', $tempPfxPath,
                '-clcerts',
                '-nokeys',
                '-out', $tempCertPath,
                '-passin', 'env:CERTTOOL_OPENSSL_PFX_PASS'
            )

            $keyExportArgs = @(
                'pkcs12',
                '-in', $tempPfxPath,
                '-nocerts',
                '-out', $tempKeyPath,
                '-passin', 'env:CERTTOOL_OPENSSL_PFX_PASS'
            )

            if ($ExportUnencryptedKey) {
                $keyExportArgs += '-nodes'
            }
            else {
                $keyExportArgs += @('-passout', 'env:CERTTOOL_OPENSSL_KEY_PASS')
            }

            Invoke-OpenSslPkcs12 -OpenSslPath $openSslPath -Arguments $keyExportArgs
        }
        finally {
            if ($BSTR -ne [IntPtr]::Zero) {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
            }
            if ($null -eq $previousPfxPass) {
                Remove-Item Env:\CERTTOOL_OPENSSL_PFX_PASS -ErrorAction SilentlyContinue
            }
            else {
                $env:CERTTOOL_OPENSSL_PFX_PASS = $previousPfxPass
            }
            if ($null -eq $previousKeyPass) {
                Remove-Item Env:\CERTTOOL_OPENSSL_KEY_PASS -ErrorAction SilentlyContinue
            }
            else {
                $env:CERTTOOL_OPENSSL_KEY_PASS = $previousKeyPass
            }
            Remove-Variable -Name plainCertPass -ErrorAction SilentlyContinue
            Remove-Variable -Name previousPfxPass -ErrorAction SilentlyContinue
            Remove-Variable -Name previousKeyPass -ErrorAction SilentlyContinue
        }
    }
    else {
        Write-Host "OpenSSL not found; using PowerShell conversion." -ForegroundColor Yellow
        Write-Verbose "Converting PFX to PEM format using NETS Export-PfxToPem..."
        $exportParams = @{
            PfxPath        = $tempPfxPath
            PfxPassword    = $certPass
            OutputKeyPath  = $tempKeyPath
            OutputCertPath = $tempCertPath
        }

        if ($ExportUnencryptedKey) {
            $exportParams.ExportUnencrypted = $true
        }
        else {
            $exportParams.KeyPassword = $certPass
        }

        $exportResult = Export-PfxToPem @exportParams
        
        if (-not $exportResult.Success) {
            throw "Failed to export certificate: $($exportResult | ConvertTo-Json)"
        }
        
        Write-Verbose "PEM export successful"
        Write-Verbose "  Key: $($exportResult.KeyPath)"
        Write-Verbose "  Cert: $($exportResult.CertPath)"
    }
    
    # Read the key and certificate files
    Write-Verbose "Reading exported PEM files..."
    $keyContent = Get-Content -Path $tempKeyPath -Raw
    $certContent = Get-Content -Path $tempCertPath -Raw
    
    # Combine certificate and key into single PEM file (cert first, then key)
    Write-Verbose "Combining certificate and key into single PEM file..."
    $combinedContent = $certContent + "`n" + $keyContent
    
    # Write the combined file
    Set-Content -Path $combined -Value $combinedContent -Encoding ASCII -Force
    Write-Host "Combined PEM file created successfully: $combined" -ForegroundColor Green
    Write-Host "File size: $((Get-Item $combined).Length) bytes" -ForegroundColor Green

    # Write separate key file
    $keyOutput = Join-Path -Path $certPath -ChildPath "$hostName`_Splunk.key"
    Set-Content -Path $keyOutput -Value $keyContent -Encoding ASCII -Force
    Write-Host "Key file created successfully: $keyOutput" -ForegroundColor Green

    if ($KeepCertificate) {
        Write-Host "Certificate retained in Windows certificate store: $certStore\$Thumbprint" -ForegroundColor Yellow
    }
    else {
        $certificateStorePath = Join-Path -Path $certStore -ChildPath $Thumbprint
        Remove-Item -Path $certificateStorePath -Force -ErrorAction Stop
        Write-Host "Certificate deleted from Windows certificate store: $certificateStorePath" -ForegroundColor Green
    }
}
catch {
    Write-Error "Error during certificate export and conversion: $_"
    throw
}
finally {
    # Clean up temporary directory
    if (Test-Path $tempDir) {
        Write-Verbose "Cleaning up temporary directory: $tempDir"
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
