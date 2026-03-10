<#
.SYNOPSIS
    Automates certificate request and acquisition from a Microsoft Certificate Authority.

.DESCRIPTION
    This script generates a certificate request (INF and CSR), submits it to a Microsoft Enterprise CA, 
    waits for approval/issuance, and imports the resulting certificate into the local machine store.
    It supports an offline mode (-GenerateOnly) for generating requests without a live CA connection.

.PARAMETER caServer
    The Configuration string for the CA (e.g. "CAServer\CA-Name"). If omitted, the script tries to detect it.

.PARAMETER certTemplate
    The name of the certificate template to use. If omitted, the script will query the CA for available templates.

.PARAMETER hostName
    The hostname to use in the certificate subject. Defaults to the local computer name.

.PARAMETER domainName
    The domain name to use in the certificate subject. Defaults to the current user's DNS domain.

.PARAMETER certSubject
    The full subject string for the certificate (e.g. "CN=server.domain.com").

.PARAMETER additionalSANs
    An array of additional DNS Subject Alternative Names (SANs) to include in the request.

.PARAMETER certStore
    The certificate store path where the issued certificate will be imported. Defaults to "Cert:\LocalMachine\My".

.PARAMETER certPath
    The local directory where temporary request files (.inf, .csr, .crt) will be stored. Defaults to the current location.

.PARAMETER friendlyName
    A friendly name to assign to the imported certificate. Defaults to "5318008".

.PARAMETER GenerateOnly
    Switch to enable offline mode. The script will generate the .inf and .csr files but will not attempt to submit them to a CA.

.EXAMPLE
    .\CertTool.ps1 -certTemplate "WebServerExportable" -additionalSANs "alias.domain.com", "other.domain.com"
    Requests a certificate using the specified template and adds extra SANs.

.EXAMPLE
    .\CertTool.ps1 -GenerateOnly
    Starts interactive prompts to generate a CSR for manual submission later.
#>
param (
    [Parameter()][string]$caServer = "",
    [Parameter()][string]$certTemplate = "",
    [Parameter()][ValidateNotNullOrEmpty()][string]$hostName = $env:COMPUTERNAME.ToUpper(),
    [Parameter()][ValidateNotNullOrEmpty()][string]$domainName = $env:USERDNSDOMAIN,
    [Parameter()][ValidateNotNullOrEmpty()][string]$certSubject = "CN=$hostName.$domainName",
    [Parameter()][string[]]$additionalSANs = @(),
    [Parameter()][ValidateNotNullOrEmpty()][string]$certStore = "Cert:\LocalMachine\My",
    [Parameter()][ValidateNotNullOrEmpty()][string]$certPath = (Get-Location).Path,
    [Parameter()][string]$friendlyName = "5318008",
    [Parameter()][switch]$GenerateOnly
)

# Import NETS module utilities when available.
$netsPath = "C:\NETS\scripts\nets_module\NETS.psd1"

$netsImported = $false
if (Test-Path $netsPath) {
    try {
        Import-Module $netsPath -Force -ErrorAction Stop
        $netsImported = $true
    }
    catch {
    }
}

if (-not $netsImported) {
    try {
        Import-Module NETS -Force -ErrorAction Stop
        $netsImported = $true
    }
    catch {
    }
}

if (-not $netsImported) {
    Write-Error "NETS module failed to load. Ensure it is installed at C:\NETS\scripts\nets_module or in PSModulePath."
    exit 1
}

if (-not $caServer) {
    try {
        $caLine = certutil -dump 2>$null | Select-String 'Config:\s+"([^"]+)"' | Select-Object -First 1
        if ($caLine -and $caLine.Matches) { 
            $caServer = $caLine.Matches[0].Groups[1].Value 
        }
    }
    catch {
        # Suppress errors, we will check if $caServer was resolved below
    }
}

if (-not $caServer) {
    Write-Warning "No Certification Authority (CA) server detected. Falling back to offline CSR generation (-GenerateOnly)."
    $GenerateOnly = $true
}


if (-not $certTemplate -and -not $GenerateOnly) {
    Write-Host "Querying CA '$caServer' for available templates..."
    # Parse templates from certutil output.
    # Lines look like "TemplateName: TemplateName -- Access is denied."
    $templateOutput = certutil -config $caServer -CATemplates 2>$null
    
    $templates = $templateOutput | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and $_ -notmatch "^CertUtil:" } | ForEach-Object { ($_.Trim() -split ":", 2)[0].Trim() }
                 
    if (-not $templates) {
        Write-Warning "Failed to retrieve certificate templates from CA '$caServer'. Switching to offline generation."
        $GenerateOnly = $true
    }
    else {
        Write-Host "`nAvailable Certificate Templates:"
        for ($i = 0; $i -lt $templates.Count; $i++) {
            Write-Host "[$($i + 1)] $($templates[$i])"
        }
        
        $selection = $null
        while ($null -eq $selection) {
            $inputstr = Read-Host "`nEnter the number of the template you want to use"
            if ([int]::TryParse($inputstr, [ref]$selection) -and $selection -ge 1 -and $selection -le $templates.Count) {
                $certTemplate = $templates[$selection - 1]
            }
            else {
                Write-Warning "Invalid selection. Please enter a number between 1 and $($templates.Count)."
                $selection = $null
            }
        }
        Write-Host "Selected Template: $certTemplate`n"
    }
}

if (-not $certTemplate -and $GenerateOnly) {
    while ([string]::IsNullOrWhiteSpace($certTemplate)) {
        $certTemplate = Read-Host "Enter the exact Certificate Template name (e.g. Server_Client_Subject_Export_Approval)"
    }
}

# Define file names
$infFile = "$certPath\$hostName.inf"
$csrFile = "$certPath\$hostName.csr"
$crtFile = "$certPath\$hostName.crt"

# Create certificate path if it doesn't exist
if (!(Test-Path $certPath)) {
    New-Item -ItemType Directory -Path $certPath | Out-Null
}

# Defaults
$keyAlgo = "RSA"
$keyLength = 4096
$providerName = ""
$exportable = "FALSE"

if (-not $GenerateOnly) {
    Write-Host "Fetching configuration for template '$certTemplate' from CA..."
    $templateDetails = certutil -v -Template $certTemplate 2>$null

    # Parse Algorithm
    $algoMatch = $templateDetails | Select-String -Pattern "TemplatePropAsymmetricAlgorithm\s*=\s*(.+)"
    if ($algoMatch) {
        $algo = $algoMatch.Matches[0].Groups[1].Value.Trim()
        if ($algo -match "ECDH") {
            $keyAlgo = $algo
        }
        elseif ($algo -match "RSA") {
            $keyAlgo = "RSA"
        }
        else {
            $keyAlgo = $algo
        }
    }

    # Parse minimum key size
    $keySizeMatch = $templateDetails | Select-String -Pattern "TemplatePropMinimumKeySize\s*=\s*\w+\s*\((\d+)\)"
    if ($keySizeMatch) {
        $keyLength = $keySizeMatch.Matches[0].Groups[1].Value
    }

    # Parse exportable key flag
    $exportableMatch = $templateDetails | Select-String -Pattern "CTPRIVATEKEY_FLAG_EXPORTABLE_KEY"
    if ($exportableMatch) {
        $exportable = "TRUE"
    }

    # Parse Provider
    $providerMatch = $templateDetails | Select-String -Pattern "0:\s*(.+?Provider.*)"
    if ($providerMatch) {
        $providerName = $providerMatch.Matches[0].Groups[1].Value.Trim()
    }
}
else {
    Write-Host "Offline generation enabled. Entering manual configuration for template: $certTemplate.`n"
    
    $validAlgos = @("RSA", "ECDH_P256", "ECDH_P384", "ECDH_P521")
    $keyAlgoInput = ""
    while ($keyAlgoInput -notin $validAlgos) {
        $keyAlgoInput = Read-Host "Enter Key Algorithm (RSA, ECDH_P256, ECDH_P384, ECDH_P521) [Default: RSA]"
        if ([string]::IsNullOrWhiteSpace($keyAlgoInput)) { $keyAlgoInput = "RSA" }
    }
    $keyAlgo = $keyAlgoInput
    
    $keyLengthInput = ""
    while (-not [int]::TryParse($keyLengthInput, [ref]$null)) {
        if ($keyAlgo -match "RSA") {
            $keyLengthInput = Read-Host "Enter Minimum Key Size (e.g. 2048, 4096) [Default: 4096]"
            if ([string]::IsNullOrWhiteSpace($keyLengthInput)) { $keyLengthInput = "4096" }
        }
        else {
            $keyLengthInput = Read-Host "Enter Minimum Key Size (e.g. 256, 384, 521) [Default: 384]"
            if ([string]::IsNullOrWhiteSpace($keyLengthInput)) { $keyLengthInput = "384" }
        }
    }
    $keyLength = $keyLengthInput
    
    $exportableInput = ""
    while ($exportableInput -notmatch "^(Y|N|TRUE|FALSE)$") {
        $exportableInput = (Read-Host "Is the private key exportable? (Y/N) [Default: N]").ToUpper()
        if ([string]::IsNullOrWhiteSpace($exportableInput)) { $exportableInput = "N" }
    }
    if ($exportableInput -eq "Y" -or $exportableInput -eq "TRUE") { $exportable = "TRUE" } else { $exportable = "FALSE" }
}

if (-not $providerName) {
    if ($keyAlgo -match "RSA") {
        $providerName = "Microsoft RSA SChannel Cryptographic Provider"
    }
    else {
        $providerName = "Microsoft Software Key Storage Provider"
    }
}

Write-Host "Template Requirements - Provider: $providerName, Algorithm: $keyAlgo ($keyLength bit), Exportable: $exportable"

# Generate INF file
$csrBase = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "$certSubject"
FriendlyName = "$friendlyName"
Exportable = $exportable
KeySpec = 1

ProviderName="$providerName"
KeyLength = $keyLength
"@

if ($keyAlgo -match "ECDH|ECDSA") {
    $csrBase += "`r`nKeyAlgorithm = $keyAlgo"
}
else {
    $csrBase += "`r`nRequestType = PKCS10"
    $csrBase += "`r`nKeyUsage = 0xA0"
    $csrBase += "`r`nMachineKeySet = TRUE"
}

$csrBase += @"

[RequestAttributes]
CertificateTemplate = "$certTemplate"

"@

$sanLines = @(
    "_continue_ = `"dns=$hostName&`"",
    "_continue_ = `"dns=$hostName.$domainName&`""
)
foreach ($san in $additionalSANs) {
    if (-not [string]::IsNullOrWhiteSpace($san)) {
        $sanLines += "_continue_ = `"dns=$san&`""
    }
}
$sanStr = $sanLines -join "`r`n"


$csrExtensions = @"
[Extensions]
2.5.29.17 = "{text}"
$sanStr
"@

$csrContent = $csrBase + $csrExtensions
$csrContent | Set-Content -Path $infFile

# Create and submit the certificate request
certreq -new $infFile $csrFile

if ($GenerateOnly) {
    Write-Host "`nOffline Generation Complete!"
    Write-Host "INF Configuration: $infFile"
    Write-Host "Certificate Request (CSR): $csrFile"
    Write-Host "Please submit the .csr file to the CA manually to obtain your .crt."
    Write-Host "certreq.exe -submit -config "$caServer" $csrFile $crtFile"
    # Clean up just INF
    Remove-Item -Path "$certPath\$hostName.inf" -Force -ErrorAction SilentlyContinue
    exit 0
}

$request = certreq -submit -config $caServer $csrFile $crtFile

# Wait for certificate approval
do {
    if (Test-Path "$certPath\$hostName.rsp") {
        Remove-Item "$certPath\$hostName.rsp"
    }
    Write-Host "Waiting for certificate approval. Request ID: $($request.split("`n ")[1])"
    Start-Sleep -Seconds 60
    certreq -config $caServer -retrieve $request.split("`n ")[1] $crtFile
} until (Test-Path $crtFile)

# Import certificate — certreq -accept links the private key, cleans up the pending request,
# and honours FriendlyName from the INF.
certreq -accept $crtFile

# Remove Files
Remove-Item -Path "$certPath\$hostName.inf" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$certPath\$hostName.csr" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$certPath\$hostName.rsp" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$certPath\$hostName.crt" -Force -ErrorAction SilentlyContinue

Write-Host "Certificate generated and imported successfully."
