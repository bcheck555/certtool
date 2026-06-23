# CertTool

A collection of PowerShell scripts to automate certificate acquisition from a Microsoft Certificate Authority (CA) and export them for Splunk compatibility.

## 📦 Features

- **Automated Certificate Request**: `CertTool.ps1` handles INF/CSR generation and submission to an Enterprise CA.
- **Offline Mode**: Generate CSRs even when the CA is unreachable for manual submission.
- **Splunk Optimization**: `Export-SplunkCert.ps1` converts Windows certificates into PEM/KEY formats with sanitized headers for Splunk.
- **Dual Output**: Produces both a combined `_Splunk.pem` (cert + key) and a separate `_Splunk.key` for use with `web.conf`.
- **PowerChute Integration**: `Export-PowerChuteCert.ps1` exports a matching Windows certificate and private key into the APC PowerChute Java keystore.

## 🛠️ Prerequisites

- **PowerShell 5.1+**
- **Microsoft Enterprise CA** (for online mode in `CertTool.ps1`)
- **OpenSSL** (included with Splunk/Universal Forwarder; `Export-SplunkCert.ps1` uses it when found and falls back to PowerShell conversion)
- **NETS PowerShell Module** (expected at `C:\NETS\scripts\nets_module` or in PSModulePath)
- **Azure Managed Identity** (required for automatic Key Vault password retrieval in `Export-SplunkCert.ps1`)
  - Falls back to interactive prompt if Key Vault is unreachable
  - Requires appropriate permissions to access the Azure Key Vault secret

---

## 🚀 Usage

The workflow typically involves two steps:

### 1. Requesting the Certificate (`CertTool.ps1`)

This script requests a certificate and imports it into the local machine store.

```powershell
.\CertTool.ps1 `
    -certTemplate "YourTemplateName" `
    -additionalSANs "alias.domain.com", "app.domain.com"
```

#### 🌐 Offline Generation (`-GenerateOnly`)

If the CA is unreachable or you need to submit the request manually, use the `-GenerateOnly` switch:

```powershell
.\CertTool.ps1 -GenerateOnly
```

The script will prompt for requirements (RSA/ECDH, Key Length, etc.) and produce a `.csr` file.

### 2. Exporting for Splunk (`Export-SplunkCert.ps1`)

Once the certificate is in the local store, use this script to export it for Splunk.
Automatic selection requires the default friendly name `5318008`, matching the certificate created by `CertTool.ps1`.

```powershell
.\Export-SplunkCert.ps1 `
    -hostName "your-host" `
    -certPath "C:\SplunkCerts"
```

**Note:** After a successful export, the certificate is deleted from the configured Windows certificate store by default. Pass `-KeepCertificate` (or `-DoNotDeleteCertificate`) to retain it.

If no password is provided, this script attempts to fetch one from Azure Key Vault (`idc-kv-test`) using Managed Identity. If the Key Vault is unreachable or the system lacks Managed Identity, it will prompt you interactively. The PFX export always uses a password. To export the private key PEM without encryption, pass `-ExportUnencryptedKey`.

For automatic retrieval, ensure:

- The VM/system has Managed Identity enabled
- The following secret exists in the Key Vault: `idc-kv-test/secrets/SplunkCertPass`
- The Managed Identity has access to retrieve this secret

### 3. Importing into APC PowerChute (`Export-PowerChuteCert.ps1`)

Imports the matching certificate and private key into the existing PowerChute Java keystore:

```powershell
.\Export-PowerChuteCert.ps1
```

Defaults:

- `keytool.exe`: `C:\Program Files\APC\PowerChute\jre_x64\bin\keytool.exe`
- Keystore: `C:\Program Files\APC\PowerChute\group1\keystore`
- Configuration: `C:\Program Files\APC\PowerChute\group1\pcnsconfig.ini`
- Windows service: `pcns1`
- Destination alias: `powerchute`
- Certificate friendly name: `5318008`

The script prompts separately for the temporary PFX password and a new PowerChute keystore password. It creates timestamped backups of the keystore and `pcnsconfig.ini`, stops `pcns1`, and updates `KeystorePassword` inside the `[NetworkManagementCard]` section. It fails safely if that section is missing. The script then starts PowerChute so it resets the keystore password and waits up to 60 seconds for the asynchronous reset to complete. After validating the new password, it stops the service again, imports and verifies the certificate, and restarts the service.

It then replaces the configured alias, verifies the imported private-key entry and certificate thumbprint, and deletes the certificate from the Windows certificate store. See the [PowerChute Network Shutdown software manual](https://se.my.site.com/ckmContent/sfc/servlet.shepherd/document/download/069Kj00000b5jR7IAI) for the vendor procedure.

Use `-KeepCertificate` to retain the Windows certificate or `-SkipBackup` to suppress both backups. When backups exist, a failure after service shutdown restores the keystore and configuration before restarting PowerChute.

---

## 📄 Output Files

Files are saved in the specified `-certPath`:

- `hostname.inf` / `hostname.csr`: Request metadata and CSR (temporary, cleaned up after submission).
- `hostname_Splunk.pem`: Combined cert + key PEM for use with `serverCert` in Splunk conf files.
- `hostname_Splunk.key`: Separate key file for use with `privKeyPath` in `web.conf`.

## ⚠️ Notes

- **Default Algorithm**: `CertTool.ps1` defaults to **RSA 4096**. You can choose ECDH variants in offline mode.
- **Permissions**:
  - `CertTool.ps1`: Requires Administrator privileges to access and import certificates to the Local Machine store.
  - `Export-SplunkCert.ps1`: Requires Administrator (or SYSTEM context) for certificate export and Key Vault access via Managed Identity.
- **CA Template**: Ensure the CA template allows "Supply in request" for the Subject Name if you override it.
- **Key Vault Reference**: The Key Vault endpoint is currently hardcoded to `idc-kv-test` for the US Government Cloud. Update the URI in `Export-SplunkCert.ps1` if using a different Key Vault.

## 🛡️ License

This script is provided as-is with no warranties. Use it at your own risk.
