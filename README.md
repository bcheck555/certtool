# CertTool

A collection of PowerShell scripts to automate certificate acquisition from a Microsoft Certificate Authority (CA) and export them for Splunk compatibility.

## 📦 Features

- **Automated Certificate Request**: `CertTool.ps1` handles INF/CSR generation and submission to an Enterprise CA.
- **Offline Mode**: Generate CSRs even when the CA is unreachable for manual submission.
- **Splunk Optimization**: `Export-SplunkCert.ps1` converts Windows certificates into PEM/KEY formats with sanitized headers for Splunk.
- **Universal Forwarder Support**: Automatically combines certificates and keys into the `_Splunk2.pem` format.

## 🛠️ Prerequisites

- **PowerShell 5.1+**
- **Microsoft Enterprise CA** (for online mode)
- **OpenSSL** (included with Splunk/Universal Forwarder)
- **NETS PowerShell Module** (expected at `C:\NETS\scripts\nets_module`)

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

```powershell
.\Export-SplunkCert.ps1 `
    -hostName "your-host" `
    -certPath "C:\SplunkCerts"
```

**Note:** This script requires a private key password. It will attempt to fetch one from Azure Key Vault or prompt you interactively.

---

## 📄 Output Files

Files are saved in the specified `-certPath`:

- `hostname.inf` / `hostname.csr`: Request metadata and CSR.
- `hostname_Splunk.pfx`: Temporary PFX export.
- `hostname_Splunk.pem` / `hostname_Splunk.key`: Individual cert and key.
- `hostname_Splunk2.pem`: Combined cert + key for Splunk.

## ⚠️ Notes

- **Default Algorithm**: `CertTool.ps1` defaults to **RSA 4096**. You can choose ECDH variants in offline mode.
- **Permissions**: Must be run as Administrator to access the Local Machine certificate store.
- **Template**: Ensure the CA template allows "Supply in request" for the Subject Name if you override it.

## 🛡️ License

This script is provided as-is with no warranties. Use it at your own risk.