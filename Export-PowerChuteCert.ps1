<#
.SYNOPSIS
    Imports a Windows certificate into the APC PowerChute Java keystore.

.DESCRIPTION
    Selects a certificate from the Windows certificate store using the same matching
    criteria as Export-SplunkCert.ps1, exports it to a temporary PFX, and imports the
    private key and certificate chain into the APC PowerChute Java keystore.

    Automatic selection requires:
    - Friendly name matching "5318008" by default
    - SAN containing hostname.domainName or hostname
    - Issuer matching the configured or detected CA
    - An available private key

    After a verified import, the Windows certificate is deleted by default. Use
    -KeepCertificate to retain it.

.PARAMETER hostName
    Hostname used for SAN matching. Defaults to the local computer name.

.PARAMETER domainName
    Domain used with hostName for FQDN SAN matching.

.PARAMETER certPass
    Password used to protect the temporary PFX. Prompts securely when omitted.

.PARAMETER keystorePass
    New password for the PowerChute Java keystore. Prompts securely when omitted.

.PARAMETER certStore
    Windows certificate store path. Defaults to Cert:\LocalMachine\My.

.PARAMETER Thumbprint
    Explicit certificate thumbprint. When supplied, automatic matching is bypassed.

.PARAMETER CAName
    CA name required during automatic matching. Auto-detected with certutil when omitted.

.PARAMETER friendlyName
    Friendly name required during automatic matching. Defaults to 5318008.

.PARAMETER keytoolPath
    Full path to keytool.exe.

.PARAMETER keystorePath
    Full path to the existing PowerChute Java keystore.

.PARAMETER configPath
    Full path to pcnsconfig.ini. The KeystorePassword setting is updated after
    the keystore password changes.

.PARAMETER serviceName
    PowerChute Network Shutdown Windows service name. Defaults to pcns1.

.PARAMETER Alias
    Destination private-key entry alias. Defaults to powerchute.

.PARAMETER KeepCertificate
    Retain the certificate in the Windows certificate store after successful import.

.PARAMETER SkipBackup
    Do not create a timestamped backup before changing the PowerChute keystore.

.EXAMPLE
    .\Export-PowerChuteCert.ps1

    Finds the matching certificate, backs up the PowerChute keystore, replaces the
    powerchute alias, verifies the import, and removes the Windows certificate.

.EXAMPLE
    .\Export-PowerChuteCert.ps1 -Thumbprint "ABC123..." -Alias "powerchute" -KeepCertificate

    Imports a specific certificate and retains it in the Windows certificate store.
#>
[CmdletBinding()]
param (
    [Parameter()][ValidateNotNullOrEmpty()][string]$hostName = $env:COMPUTERNAME.ToUpper(),
    [Parameter()][ValidateNotNullOrEmpty()][string]$domainName = $env:USERDNSDOMAIN,
    [Parameter()][ValidateNotNullOrEmpty()][SecureString]$certPass,
    [Parameter()][ValidateNotNullOrEmpty()][SecureString]$keystorePass,
    [Parameter()][ValidateNotNullOrEmpty()][string]$certStore = "Cert:\LocalMachine\My",
    [Parameter()][string]$Thumbprint = "",
    [Parameter()][string]$CAName = "",
    [Parameter()][ValidateNotNullOrEmpty()][string]$friendlyName = "5318008",
    [Parameter()][ValidateNotNullOrEmpty()][string]$keytoolPath = "C:\Program Files\APC\PowerChute\jre_x64\bin\keytool.exe",
    [Parameter()][ValidateNotNullOrEmpty()][string]$keystorePath = "C:\Program Files\APC\PowerChute\group1\keystore",
    [Parameter()][ValidateNotNullOrEmpty()][string]$configPath = "C:\Program Files\APC\PowerChute\group1\pcnsconfig.ini",
    [Parameter()][ValidateNotNullOrEmpty()][string]$serviceName = "pcns1",
    [Parameter()][ValidateNotNullOrEmpty()][string]$Alias = "powerchute",
    [Parameter()][Alias('DoNotDeleteCertificate')][switch]$KeepCertificate,
    [Parameter()][switch]$SkipBackup
)

function Test-BlankSecureString {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [SecureString]$SecureString
    )

    return ($SecureString.Length -eq 0)
}

function ConvertTo-PlainText {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [SecureString]$SecureString
    )

    $bstr = [IntPtr]::Zero
    try {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Set-PcnsKeystorePassword {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [string]$Path,

        [Parameter(Mandatory=$true)]
        [string]$Password
    )

    $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
    $sectionIndex = -1
    for ($index = 0; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -match '^\s*\[NetworkManagementCard\]\s*$') {
            $sectionIndex = $index
            break
        }
    }

    if ($sectionIndex -lt 0) {
        throw "The [NetworkManagementCard] section was not found in '$Path'."
    }

    $nextSectionIndex = $lines.Count
    for ($index = $sectionIndex + 1; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -match '^\s*\[[^\]]+\]\s*$') {
            $nextSectionIndex = $index
            break
        }
    }

    $updatedLines = New-Object System.Collections.Generic.List[string]
    for ($index = 0; $index -le $sectionIndex; $index++) {
        $updatedLines.Add($lines[$index])
    }

    $passwordWritten = $false
    for ($index = $sectionIndex + 1; $index -lt $nextSectionIndex; $index++) {
        if ($lines[$index] -match '^\s*KeystorePassword\s*=') {
            if (-not $passwordWritten) {
                $updatedLines.Add("KeystorePassword = $Password")
                $passwordWritten = $true
            }
            continue
        }
        $updatedLines.Add($lines[$index])
    }

    if (-not $passwordWritten) {
        $updatedLines.Add("KeystorePassword = $Password")
    }

    for ($index = $nextSectionIndex; $index -lt $lines.Count; $index++) {
        $updatedLines.Add($lines[$index])
    }

    Set-Content -LiteralPath $Path -Value $updatedLines -Encoding ASCII -Force -ErrorAction Stop
}

function Invoke-Keytool {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [string]$Path,

        [Parameter(Mandatory=$true)]
        [string[]]$Arguments,

        [Parameter()]
        [switch]$AllowFailure
    )

    $effectiveArguments = @(
        '-J-Duser.language=en',
        '-J-Duser.country=US'
    ) + $Arguments

    Write-Verbose "Running keytool $($effectiveArguments -join ' ')"
    $output = @(& $Path @effectiveArguments 2>&1)
    $exitCode = $LASTEXITCODE
    $outputText = ($output | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine

    if ($exitCode -ne 0 -and -not $AllowFailure) {
        throw "keytool failed with exit code $exitCode`n$outputText"
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = $outputText
    }
}

if (-not (Test-Path -LiteralPath $keytoolPath -PathType Leaf)) {
    throw "keytool.exe not found at '$keytoolPath'"
}

if (-not (Test-Path -LiteralPath $keystorePath -PathType Leaf)) {
    throw "PowerChute keystore not found at '$keystorePath'. Refusing to create a new keystore."
}

if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "PowerChute configuration file not found at '$configPath'."
}

$powerChuteService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $powerChuteService) {
    throw "PowerChute service '$serviceName' was not found."
}

if (-not $PSBoundParameters.ContainsKey('certPass')) {
    $certPass = Read-Host -Prompt "Enter a password for the temporary PFX" -AsSecureString
}

if (-not $PSBoundParameters.ContainsKey('keystorePass')) {
    $keystorePass = Read-Host -Prompt "Enter the new PowerChute keystore password" -AsSecureString
}

if ((Test-BlankSecureString -SecureString $certPass) -or
    (Test-BlankSecureString -SecureString $keystorePass)) {
    throw "PFX and new keystore passwords cannot be blank."
}

if (-not $CAName) {
    try {
        $caLine = certutil -dump 2>$null | Select-String 'Name:\s+(.+)' | Select-Object -First 1
        if ($caLine -and $caLine.Matches) {
            $rawCAName = $caLine.Matches[0].Groups[1].Value.Trim().Trim('"')
            $CAName = if ($rawCAName -match '\\(.+)$') {
                $Matches[1].Trim()
            }
            else {
                $rawCAName
            }
            Write-Verbose "Detected CA name: '$CAName'"
        }
    }
    catch {
        Write-Warning "Failed to detect CA name via certutil. Certificate issuer matching will be skipped."
    }
}

$sanHostname = "$hostName.$domainName"
Write-Verbose "Certificate store: $certStore"
Write-Verbose "Required friendly name: $friendlyName"
Write-Verbose "Required SAN: $sanHostname or $hostName"
Write-Verbose "Required CA: $CAName"

if (-not $Thumbprint) {
    $allCerts = @(Get-ChildItem -Path $certStore -ErrorAction SilentlyContinue |
        Where-Object { $_.HasPrivateKey })

    if (-not $allCerts) {
        throw "No certificates with private keys found in store '$certStore'"
    }

    $cert = $null
    foreach ($candidate in $allCerts) {
        Write-Verbose "Checking certificate: Subject=$($candidate.Subject), Thumbprint=$($candidate.Thumbprint)"

        if ($candidate.FriendlyName -ine $friendlyName) {
            Write-Verbose "Friendly name mismatch: '$($candidate.FriendlyName)'"
            continue
        }

        $sanExtension = $candidate.Extensions |
            Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" } |
            Select-Object -First 1
        if (-not $sanExtension) {
            Write-Verbose "No SAN extension"
            continue
        }

        $sanValue = $sanExtension.Format($false)
        $sanMatches = [regex]::Matches(
            $sanValue,
            "DNS Name=([^,\r\n]+)",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        $foundSAN = $false
        foreach ($sanMatch in $sanMatches) {
            $san = $sanMatch.Groups[1].Value.Trim()
            if ($san -ieq $sanHostname -or $san -ieq $hostName) {
                $foundSAN = $true
                break
            }
        }
        if (-not $foundSAN) {
            Write-Verbose "SAN mismatch: $sanValue"
            continue
        }

        if ($CAName -and $candidate.Issuer -notmatch [regex]::Escape($CAName)) {
            Write-Verbose "Issuer mismatch: $($candidate.Issuer)"
            continue
        }

        try {
            if ($null -eq $candidate.PrivateKey -and
                $null -eq $candidate.GetRSAPrivateKey() -and
                $null -eq $candidate.GetECDsaPrivateKey()) {
                Write-Verbose "Private key unavailable"
                continue
            }
        }
        catch {
            Write-Verbose "Private key check failed: $($_.Exception.Message)"
            continue
        }

        $cert = $candidate
        break
    }

    if (-not $cert) {
        throw "Could not find a certificate in '$certStore' matching friendly name '$friendlyName', SAN '$sanHostname' or '$hostName', CA '$CAName', and an available private key."
    }

    $Thumbprint = $cert.Thumbprint
}

$normalizedThumbprint = ($Thumbprint -replace '\s', '').ToUpperInvariant()
$certToExport = Get-ChildItem -Path $certStore -ErrorAction Stop |
    Where-Object { ($_.Thumbprint -replace '\s', '').ToUpperInvariant() -eq $normalizedThumbprint } |
    Select-Object -First 1

if (-not $certToExport) {
    throw "Certificate with thumbprint '$Thumbprint' not found in store '$certStore'"
}

if (-not $certToExport.HasPrivateKey) {
    throw "Certificate with thumbprint '$Thumbprint' does not have a private key"
}

Write-Host "Selected certificate: $($certToExport.Subject)" -ForegroundColor Green
Write-Host "Thumbprint: $($certToExport.Thumbprint)" -ForegroundColor Green

$tempDir = Join-Path -Path $env:TEMP -ChildPath "powerchute_cert_$([Guid]::NewGuid())"
$tempPfxPath = Join-Path -Path $tempDir -ChildPath "certificate.pfx"
$verifiedCertPath = Join-Path -Path $tempDir -ChildPath "verified.cer"
$pfxPasswordVariable = "CERTTOOL_PFX_PASS_$([Guid]::NewGuid().ToString('N'))"
$keystorePasswordVariable = "CERTTOOL_KEYSTORE_PASS_$([Guid]::NewGuid().ToString('N'))"
$backupPath = $null
$configBackupPath = $null
$serviceStoppedByScript = $false
$mutationStarted = $false

New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $plainPfxPassword = ConvertTo-PlainText -SecureString $certPass
    $plainKeystorePassword = ConvertTo-PlainText -SecureString $keystorePass

    [Environment]::SetEnvironmentVariable($pfxPasswordVariable, $plainPfxPassword, 'Process')
    [Environment]::SetEnvironmentVariable($keystorePasswordVariable, $plainKeystorePassword, 'Process')
    $plainPfxPassword = $null

    $certToExport |
        Export-PfxCertificate -FilePath $tempPfxPath -Password $certPass -Force |
        Out-Null

    $sourceList = Invoke-Keytool -Path $keytoolPath -Arguments @(
        '-list',
        '-v',
        '-storetype', 'PKCS12',
        '-keystore', $tempPfxPath,
        '-storepass:env', $pfxPasswordVariable
    )

    $sourceAliases = @(
        [regex]::Matches($sourceList.Output, '(?im)^\s*Alias name:\s*(.+?)\s*$') |
            ForEach-Object { $_.Groups[1].Value.Trim() }
    )
    if ($sourceAliases.Count -ne 1) {
        throw "Expected exactly one entry in the temporary PFX; found $($sourceAliases.Count)."
    }
    $sourceAlias = $sourceAliases[0]

    if (-not $SkipBackup) {
        $timestamp = Get-Date -Format 'yyyyMMddHHmmssfff'
        $backupPath = "$keystorePath.$timestamp.bak"
        $configBackupPath = "$configPath.$timestamp.bak"
        Copy-Item -LiteralPath $keystorePath -Destination $backupPath -Force -ErrorAction Stop
        Copy-Item -LiteralPath $configPath -Destination $configBackupPath -Force -ErrorAction Stop
        Write-Host "PowerChute keystore backup created: $backupPath" -ForegroundColor Green
        Write-Host "PowerChute configuration backup created: $configBackupPath" -ForegroundColor Green
    }

    if ($powerChuteService.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "Stopping PowerChute service '$serviceName'..." -ForegroundColor Yellow
        Stop-Service -Name $serviceName -Force -ErrorAction Stop
        $powerChuteService.WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Stopped,
            [TimeSpan]::FromSeconds(60)
        )
        $serviceStoppedByScript = $true
    }

    $mutationStarted = $true
    Set-PcnsKeystorePassword -Path $configPath -Password $plainKeystorePassword
    Write-Host "Updated KeystorePassword in [NetworkManagementCard]: $configPath" -ForegroundColor Green

    Write-Host "Starting PowerChute service '$serviceName' to apply the keystore password..." -ForegroundColor Yellow
    Start-Service -Name $serviceName -ErrorAction Stop
    $powerChuteService.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(60)
    )
    $serviceStoppedByScript = $false

    $passwordResetDeadline = [DateTime]::UtcNow.AddSeconds(60)
    $passwordResetApplied = $false
    do {
        $passwordCheck = Invoke-Keytool -Path $keytoolPath -Arguments @(
            '-list',
            '-keystore', $keystorePath,
            '-storepass:env', $keystorePasswordVariable
        ) -AllowFailure

        if ($passwordCheck.ExitCode -eq 0) {
            $passwordResetApplied = $true
            break
        }

        $powerChuteService.Refresh()
        if ($powerChuteService.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            throw "PowerChute service '$serviceName' stopped before applying the new keystore password."
        }

        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $passwordResetDeadline)

    if (-not $passwordResetApplied) {
        throw "PowerChute did not apply the new keystore password within 60 seconds. Last keytool result: $($passwordCheck.Output)"
    }

    Write-Host "PowerChute applied the new keystore password successfully." -ForegroundColor Green

    Write-Host "Stopping PowerChute service '$serviceName' for certificate import..." -ForegroundColor Yellow
    Stop-Service -Name $serviceName -Force -ErrorAction Stop
    $powerChuteService.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Stopped,
        [TimeSpan]::FromSeconds(60)
    )
    $serviceStoppedByScript = $true

    $destinationList = Invoke-Keytool -Path $keytoolPath -Arguments @(
        '-list',
        '-v',
        '-keystore', $keystorePath,
        '-storepass:env', $keystorePasswordVariable
    )

    $destinationAliases = @(
        [regex]::Matches($destinationList.Output, '(?im)^\s*Alias name:\s*(.+?)\s*$') |
            ForEach-Object { $_.Groups[1].Value.Trim() }
    )

    if ($destinationAliases -icontains $Alias) {
        Invoke-Keytool -Path $keytoolPath -Arguments @(
            '-delete',
            '-alias', $Alias,
            '-keystore', $keystorePath,
            '-storepass:env', $keystorePasswordVariable
        ) | Out-Null
    }

    Invoke-Keytool -Path $keytoolPath -Arguments @(
        '-importkeystore',
        '-noprompt',
        '-srckeystore', $tempPfxPath,
        '-srcstoretype', 'PKCS12',
        '-srcstorepass:env', $pfxPasswordVariable,
        '-srckeypass:env', $pfxPasswordVariable,
        '-srcalias', $sourceAlias,
        '-destkeystore', $keystorePath,
        '-deststorepass:env', $keystorePasswordVariable,
        '-destkeypass:env', $keystorePasswordVariable,
        '-destalias', $Alias
    ) | Out-Null

    $verifiedEntry = Invoke-Keytool -Path $keytoolPath -Arguments @(
        '-list',
        '-v',
        '-alias', $Alias,
        '-keystore', $keystorePath,
        '-storepass:env', $keystorePasswordVariable
    )
    if ($verifiedEntry.Output -notmatch '(?im)^\s*Entry type:\s*PrivateKeyEntry\s*$') {
        throw "Imported alias '$Alias' is not a PrivateKeyEntry."
    }

    Invoke-Keytool -Path $keytoolPath -Arguments @(
        '-exportcert',
        '-alias', $Alias,
        '-keystore', $keystorePath,
        '-storepass:env', $keystorePasswordVariable,
        '-file', $verifiedCertPath
    ) | Out-Null

    $verifiedCertificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($verifiedCertPath)
    $verifiedThumbprint = ($verifiedCertificate.Thumbprint -replace '\s', '').ToUpperInvariant()
    if ($verifiedThumbprint -ne $normalizedThumbprint) {
        throw "Imported certificate thumbprint '$verifiedThumbprint' does not match selected certificate '$normalizedThumbprint'."
    }

    Write-Host "Certificate imported and verified in PowerChute keystore under alias '$Alias'." -ForegroundColor Green

    if ($KeepCertificate) {
        Write-Host "Certificate retained in Windows certificate store: $certStore\$normalizedThumbprint" -ForegroundColor Yellow
    }
    else {
        $certificateStorePath = Join-Path -Path $certStore -ChildPath $normalizedThumbprint
        Remove-Item -Path $certificateStorePath -Force -ErrorAction Stop
        Write-Host "Certificate deleted from Windows certificate store: $certificateStorePath" -ForegroundColor Green
    }

}
catch {
    $operationError = $_
    if ($mutationStarted -and $backupPath -and $configBackupPath) {
        try {
            $powerChuteService.Refresh()
            if ($powerChuteService.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                $powerChuteService.WaitForStatus(
                    [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                    [TimeSpan]::FromSeconds(60)
                )
                $serviceStoppedByScript = $true
            }
            Copy-Item -LiteralPath $backupPath -Destination $keystorePath -Force -ErrorAction Stop
            Copy-Item -LiteralPath $configBackupPath -Destination $configPath -Force -ErrorAction Stop
            Write-Warning "PowerChute keystore and configuration restored from backups."
        }
        catch {
            Write-Warning "Automatic rollback failed. Restore '$backupPath' and '$configBackupPath' manually before starting PowerChute. Rollback error: $_"
        }
    }
    elseif ($mutationStarted -and $SkipBackup) {
        Write-Warning "PowerChute mutation failed and -SkipBackup prevented automatic rollback."
    }
    Write-Error "PowerChute certificate import failed: $operationError"
    throw $operationError
}
finally {
    if ($serviceStoppedByScript) {
        try {
            Write-Host "Starting PowerChute service '$serviceName'..." -ForegroundColor Yellow
            Start-Service -Name $serviceName -ErrorAction Stop
            $powerChuteService.WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Running,
                [TimeSpan]::FromSeconds(60)
            )
            Write-Host "PowerChute service '$serviceName' is running." -ForegroundColor Green
        }
        catch {
            Write-Error "Failed to restart PowerChute service '$serviceName': $_"
        }
    }

    [Environment]::SetEnvironmentVariable($pfxPasswordVariable, $null, 'Process')
    [Environment]::SetEnvironmentVariable($keystorePasswordVariable, $null, 'Process')
    Remove-Variable -Name plainPfxPassword -ErrorAction SilentlyContinue
    Remove-Variable -Name plainKeystorePassword -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
