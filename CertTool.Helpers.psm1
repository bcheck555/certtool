#############################################################################
# CertTool local helpers
#############################################################################

<#
.SYNOPSIS
    Checks whether the Az module is available.

.DESCRIPTION
    Returns $true when Az is available in the current session or module path.
    When -InstallIfMissing is specified, attempts to install Az in the current
    user scope. When -Quiet is specified, suppresses status output.
#>
function Test-AzModule {
    [CmdletBinding()]
    param(
        [switch]$Quiet,
        [switch]$InstallIfMissing
    )

    try {
        $loadedModule = Get-Module -Name Az* -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($loadedModule) {
            if (-not $Quiet) {
                Write-Verbose "Az module already loaded: $($loadedModule.Name) $($loadedModule.Version)"
            }
            return $true
        }

        $availableModule = Get-Module -ListAvailable -Name Az* -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($availableModule) {
            try {
                Import-Module Az.Accounts -ErrorAction SilentlyContinue | Out-Null
            }
            catch {
            }

            if (-not $Quiet) {
                Write-Verbose "Az module available: $($availableModule.Name) $($availableModule.Version)"
            }
            return $true
        }

        if (-not $InstallIfMissing) {
            if (-not $Quiet) {
                Write-Verbose "Az module not found in PSModulePath"
            }
            return $false
        }

        if (-not $Quiet) {
            Write-Host "Az module not found. Attempting installation..."
        }

        Install-Module -Name Az -AllowClobber -Scope CurrentUser -Force -ErrorAction Stop
        Import-Module Az.Accounts -ErrorAction SilentlyContinue | Out-Null

        if (-not $Quiet) {
            Write-Host "Az module installed successfully."
        }

        return $true
    }
    catch {
        if (-not $Quiet) {
            Write-Warning "Failed to validate Az module: $($_.Exception.Message)"
        }
        return $false
    }
}

<#
.SYNOPSIS
    Exports certificate and private key from a PFX file into PEM files.

.DESCRIPTION
    Converts a PFX/P12 certificate bundle into separate PEM key and certificate
    files. Supports encrypted PKCS#8 key export or unencrypted private key
    export. On PowerShell Core, RSA and ECDSA keys are supported through modern
    .NET APIs. On Windows PowerShell 5.1, RSA is supported.

.PARAMETER PfxPath
    Path to the input PFX/P12 file.

.PARAMETER PfxPassword
    SecureString password used to open the PFX.

.PARAMETER OutputKeyPath
    Destination path for the private key PEM file.

.PARAMETER OutputCertPath
    Destination path for the certificate PEM file.

.PARAMETER KeyPassword
    Optional SecureString password used to encrypt the exported key when
    -ExportUnencrypted is not specified.

.PARAMETER ExportUnencrypted
    Exports an unencrypted private key when provided.

.OUTPUTS
    Hashtable with Success, KeyPath, CertPath, and Encrypted fields.
#>
function Export-PfxToPem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$PfxPath,

        [Parameter(Mandatory=$true)]
        [SecureString]$PfxPassword,

        [Parameter(Mandatory=$true)]
        [string]$OutputKeyPath,

        [Parameter(Mandatory=$true)]
        [string]$OutputCertPath,

        [Parameter(Mandatory=$false)]
        [SecureString]$KeyPassword,

        [Parameter(Mandatory=$false)]
        [switch]$ExportUnencrypted
    )

    if (-not (Test-Path $PfxPath)) {
        throw "PFX file not found: $PfxPath"
    }

    if (-not $ExportUnencrypted -and -not $KeyPassword) {
        throw "KeyPassword is required when exporting encrypted private keys. Use -ExportUnencrypted to skip encryption."
    }

    $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
    $pfxPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)

    $keyPass = ""
    if (-not $ExportUnencrypted) {
        $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($KeyPassword)
        $keyPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }

    if ($PSVersionTable.PSEdition -eq 'Core') {
        $code = @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

#pragma warning disable SYSLIB0057
public class NETSKeyExporter {
    public static void ExportEncrypted(string pfxPath, string pfxPass, string outPath, string keyPass) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);
        AsymmetricAlgorithm key = cert.GetRSAPrivateKey();
        if (key == null) key = cert.GetECDsaPrivateKey();
        if (key == null) throw new Exception("Private key not found or not exportable.");

        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100000);
        byte[] pkcs8Bytes = key.ExportEncryptedPkcs8PrivateKey(keyPass.ToCharArray(), pbe);
        string b64 = Convert.ToBase64String(pkcs8Bytes, Base64FormattingOptions.InsertLineBreaks);
        string pem = "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n" + b64 + "\r\n-----END ENCRYPTED PRIVATE KEY-----";
        File.WriteAllText(outPath, pem, Encoding.ASCII);
    }

    public static void ExportUnencrypted(string pfxPath, string pfxPass, string outPath) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);
        AsymmetricAlgorithm key = cert.GetRSAPrivateKey();
        if (key == null) key = cert.GetECDsaPrivateKey();
        if (key == null) throw new Exception("Private key not found or not exportable.");

        byte[] pkcs8Bytes = key.ExportPkcs8PrivateKey();
        string b64 = Convert.ToBase64String(pkcs8Bytes, Base64FormattingOptions.InsertLineBreaks);
        string pem = "-----BEGIN PRIVATE KEY-----\r\n" + b64 + "\r\n-----END PRIVATE KEY-----";
        File.WriteAllText(outPath, pem, Encoding.ASCII);
    }

    public static void ExportCertificate(string pfxPath, string pfxPass, string outPath) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);
        byte[] certBytes = cert.Export(X509ContentType.Cert);
        string b64 = Convert.ToBase64String(certBytes, Base64FormattingOptions.InsertLineBreaks);
        string pem = "-----BEGIN CERTIFICATE-----\r\n" + b64 + "\r\n-----END CERTIFICATE-----";
        File.WriteAllText(outPath, pem, Encoding.ASCII);
    }
}
#pragma warning restore SYSLIB0057
"@
    }
    else {
        $code = @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Collections.Generic;
using System.Linq;

public class NETSKeyExporter {
    public static void ExportEncrypted(string pfxPath, string pfxPass, string outPath, string keyPass) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);

        if (!cert.HasPrivateKey) {
            throw new Exception("Certificate does not contain a private key or key is not exportable");
        }

        byte[] pkcs8 = null;

        RSACryptoServiceProvider rsa = cert.PrivateKey as RSACryptoServiceProvider;
        if (rsa != null) {
            RSAParameters rsaParams = rsa.ExportParameters(true);
            byte[] pkcs1 = EncodePKCS1RSA(rsaParams);
            pkcs8 = WrapPKCS8RSA(pkcs1);
        } else {
            RSACng rsaCng = cert.PrivateKey as RSACng;
            if (rsaCng != null) {
                RSAParameters rsaParams = rsaCng.ExportParameters(true);
                byte[] pkcs1 = EncodePKCS1RSA(rsaParams);
                pkcs8 = WrapPKCS8RSA(pkcs1);
            } else {
                string alg = cert.SignatureAlgorithm.FriendlyName ?? cert.PublicKey.Oid.FriendlyName ?? "Unknown";
                if (alg.Contains("ECC") || alg.Contains("ECDSA")) {
                    throw new Exception("ECC/ECDSA certificates are not supported in PowerShell 5.1 (.NET Framework). " +
                        "Please use PowerShell 7+ for ECC certificate export. " +
                        "Detected algorithm: " + alg);
                }

                AsymmetricAlgorithm key = cert.PrivateKey;
                throw new Exception("Private key type not supported. " +
                    "Algorithm: " + alg + ", " +
                    "PrivateKey type: " + (key != null ? key.GetType().FullName : "null") + ". " +
                    "Only RSA keys are supported in PowerShell 5.1. Use PowerShell 7+ for ECC/ECDSA support.");
            }
        }

        if (pkcs8 == null) {
            throw new Exception("Failed to export private key");
        }

        byte[] encryptedPkcs8 = EncryptPKCS8(pkcs8, keyPass);

        string b64 = Convert.ToBase64String(encryptedPkcs8, Base64FormattingOptions.InsertLineBreaks);
        string pem = @"-----BEGIN ENCRYPTED PRIVATE KEY-----
" + b64 + @"
-----END ENCRYPTED PRIVATE KEY-----";
        File.WriteAllText(outPath, pem, Encoding.ASCII);
    }

    private static byte[] WrapPKCS8RSA(byte[] pkcs1) {
        List<byte> result = new List<byte>();

        result.AddRange(EncodeInteger(new byte[] { 0 }));

        byte[] rsaOid = new byte[] { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
        byte[] nullParam = new byte[] { 0x05, 0x00 };
        result.AddRange(EncodeSequence(rsaOid.Concat(nullParam).ToArray()));

        result.AddRange(EncodeOctetString(pkcs1));

        return EncodeSequence(result.ToArray());
    }

    private static byte[] EncryptPKCS8(byte[] pkcs8, string password) {
        byte[] salt = new byte[16];
        using (var rng = new RNGCryptoServiceProvider()) {
            rng.GetBytes(salt);
        }

        int iterations = 10000;
        byte[] key;
        byte[] iv;

        using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations)) {
            key = pbkdf2.GetBytes(32);
            iv = pbkdf2.GetBytes(16);
        }

        byte[] encrypted;
        using (Aes aes = Aes.Create()) {
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;

            using (var encryptor = aes.CreateEncryptor())
            using (var ms = new MemoryStream()) {
                using (var cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write)) {
                    cs.Write(pkcs8, 0, pkcs8.Length);
                    cs.FlushFinalBlock();
                }
                encrypted = ms.ToArray();
            }
        }

        return BuildEncryptedPrivateKeyInfo(encrypted, salt, iterations, iv);
    }

    private static byte[] BuildEncryptedPrivateKeyInfo(byte[] encryptedData, byte[] salt, int iterations, byte[] iv) {
        List<byte> result = new List<byte>();

        byte[] pbes2Oid = new byte[] { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d };
        byte[] pbkdf2Oid = new byte[] { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c };
        byte[] aes256cbcOid = new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a };

        List<byte> pbkdf2Params = new List<byte>();
        pbkdf2Params.AddRange(EncodeOctetString(salt));
        pbkdf2Params.AddRange(EncodeInteger(BitConverter.GetBytes(iterations).Reverse().ToArray()));

        List<byte> encScheme = new List<byte>();
        encScheme.AddRange(aes256cbcOid);
        encScheme.AddRange(EncodeOctetString(iv));

        List<byte> pbes2Params = new List<byte>();
        pbes2Params.AddRange(EncodeSequence(pbkdf2Oid.Concat(EncodeSequence(pbkdf2Params.ToArray())).ToArray()));
        pbes2Params.AddRange(EncodeSequence(encScheme.ToArray()));

        List<byte> algId = new List<byte>();
        algId.AddRange(pbes2Oid);
        algId.AddRange(EncodeSequence(pbes2Params.ToArray()));

        result.AddRange(EncodeSequence(algId.ToArray()));
        result.AddRange(EncodeOctetString(encryptedData));

        return EncodeSequence(result.ToArray());
    }

    private static byte[] EncodeOctetString(byte[] data) {
        List<byte> result = new List<byte>();
        result.Add(0x04);
        result.AddRange(EncodeLength(data.Length));
        result.AddRange(data);
        return result.ToArray();
    }

    public static void ExportUnencrypted(string pfxPath, string pfxPass, string outPath) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);

        if (!cert.HasPrivateKey) {
            throw new Exception("Certificate does not contain a private key or key is not exportable");
        }

        RSACryptoServiceProvider rsa = cert.PrivateKey as RSACryptoServiceProvider;
        if (rsa != null) {
            RSAParameters rsaParams = rsa.ExportParameters(true);
            byte[] pkcs1 = EncodePKCS1RSA(rsaParams);

            string b64 = Convert.ToBase64String(pkcs1, Base64FormattingOptions.InsertLineBreaks);
            string pem = "-----BEGIN RSA PRIVATE KEY-----\r\n" + b64 + "\r\n-----END RSA PRIVATE KEY-----";
            File.WriteAllText(outPath, pem, Encoding.ASCII);
        } else {
            RSACng rsaCng = cert.PrivateKey as RSACng;
            if (rsaCng != null) {
                RSAParameters rsaParams = rsaCng.ExportParameters(true);
                byte[] pkcs1 = EncodePKCS1RSA(rsaParams);

                string b64 = Convert.ToBase64String(pkcs1, Base64FormattingOptions.InsertLineBreaks);
                string pem = "-----BEGIN RSA PRIVATE KEY-----\r\n" + b64 + "\r\n-----END RSA PRIVATE KEY-----";
                File.WriteAllText(outPath, pem, Encoding.ASCII);
            } else {
                string alg = cert.SignatureAlgorithm.FriendlyName ?? cert.PublicKey.Oid.FriendlyName ?? "Unknown";
                if (alg.Contains("ECC") || alg.Contains("ECDSA")) {
                    throw new Exception("ECC/ECDSA certificates are not supported in PowerShell 5.1 (.NET Framework). " +
                        "Please use PowerShell 7+ for ECC certificate export. " +
                        "Detected algorithm: " + alg);
                }

                AsymmetricAlgorithm key = cert.PrivateKey;
                throw new Exception("Private key type not supported. " +
                    "Algorithm: " + alg + ", " +
                    "PrivateKey type: " + (key != null ? key.GetType().FullName : "null") + ". " +
                    "Only RSA keys are supported in PowerShell 5.1. Use PowerShell 7+ for ECC/ECDSA support.");
            }
        }
    }

    private static byte[] EncodePKCS1RSA(RSAParameters rsa) {
        List<byte> bytes = new List<byte>();

        var version = EncodeInteger(new byte[] { 0 });
        var modulus = EncodeInteger(rsa.Modulus);
        var publicExp = EncodeInteger(rsa.Exponent);
        var privateExp = EncodeInteger(rsa.D);
        var prime1 = EncodeInteger(rsa.P);
        var prime2 = EncodeInteger(rsa.Q);
        var exp1 = EncodeInteger(rsa.DP);
        var exp2 = EncodeInteger(rsa.DQ);
        var coeff = EncodeInteger(rsa.InverseQ);

        bytes.AddRange(version);
        bytes.AddRange(modulus);
        bytes.AddRange(publicExp);
        bytes.AddRange(privateExp);
        bytes.AddRange(prime1);
        bytes.AddRange(prime2);
        bytes.AddRange(exp1);
        bytes.AddRange(exp2);
        bytes.AddRange(coeff);

        return EncodeSequence(bytes.ToArray());
    }

    private static byte[] EncodeInteger(byte[] value) {
        int start = 0;
        while (start < value.Length && value[start] == 0) start++;
        if (start == value.Length) start = value.Length - 1;

        bool needPadding = value[start] >= 0x80;
        int length = value.Length - start + (needPadding ? 1 : 0);

        List<byte> result = new List<byte>();
        result.Add(0x02);
        result.AddRange(EncodeLength(length));
        if (needPadding) result.Add(0x00);
        for (int i = start; i < value.Length; i++) {
            result.Add(value[i]);
        }
        return result.ToArray();
    }

    private static byte[] EncodeSequence(byte[] content) {
        List<byte> result = new List<byte>();
        result.Add(0x30);
        result.AddRange(EncodeLength(content.Length));
        result.AddRange(content);
        return result.ToArray();
    }

    private static byte[] EncodeLength(int length) {
        if (length < 128) {
            return new byte[] { (byte)length };
        }

        List<byte> temp = new List<byte>();
        while (length > 0) {
            temp.Insert(0, (byte)(length & 0xFF));
            length >>= 8;
        }

        List<byte> result = new List<byte>();
        result.Add((byte)(0x80 | temp.Count));
        result.AddRange(temp);
        return result.ToArray();
    }

    public static void ExportCertificate(string pfxPath, string pfxPass, string outPath) {
        var cert = new X509Certificate2(pfxPath, pfxPass, X509KeyStorageFlags.Exportable);
        byte[] certBytes = cert.Export(X509ContentType.Cert);
        string b64 = Convert.ToBase64String(certBytes, Base64FormattingOptions.InsertLineBreaks);
        string pem = "-----BEGIN CERTIFICATE-----\r\n" + b64 + "\r\n-----END CERTIFICATE-----";
        File.WriteAllText(outPath, pem, Encoding.ASCII);
    }
}
"@
    }

    $typeName = "NETSKeyExporter"
    if (-not ($typeName -as [type])) {
        try {
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $assemblies = @("System.Security.Cryptography")
            }
            else {
                $assemblies = @("System.Security", "System.Core")
            }

            Add-Type -TypeDefinition $code -Language CSharp -ReferencedAssemblies $assemblies
        }
        catch {
            throw "Failed to compile key exporter: $($_.Exception.Message)"
        }
    }

    try {
        if ($ExportUnencrypted) {
            [NETSKeyExporter]::ExportUnencrypted($PfxPath, $pfxPass, $OutputKeyPath)
        }
        else {
            [NETSKeyExporter]::ExportEncrypted($PfxPath, $pfxPass, $OutputKeyPath, $keyPass)
        }

        [NETSKeyExporter]::ExportCertificate($PfxPath, $pfxPass, $OutputCertPath)

        return @{
            Success   = $true
            KeyPath   = $OutputKeyPath
            CertPath  = $OutputCertPath
            Encrypted = (-not $ExportUnencrypted)
        }
    }
    catch {
        throw "Export failed: $($_.Exception.Message)"
    }
}

Export-ModuleMember -Function @(
    'Test-AzModule',
    'Export-PfxToPem'
)
