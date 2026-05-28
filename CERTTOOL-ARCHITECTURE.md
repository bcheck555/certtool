# CertTool Architecture

Readable map of the `certtool` PowerShell scripts. Repetitive encoding and file helper details are collapsed.

## High-Level Architecture

`certtool` has two script entry points and one shared helper module.

- `CertTool.ps1` creates an INF request file, generates a CSR, optionally submits it to a Microsoft CA, waits for approval, then accepts the issued certificate.
- `Export-SplunkCert.ps1` locates an existing certificate in the local Windows certificate store, exports it to PFX, converts it to PEM, then writes Splunk-ready output files.
- `CertTool.Helpers.psm1` provides shared support for optional Az module detection and PFX-to-PEM conversion through compiled in-memory C#.

```mermaid
flowchart LR
    User[Operator] --> CertTool[CertTool.ps1]
    User --> ExportSplunk[Export-SplunkCert.ps1]

    CertTool --> CertUtil[certutil.exe]
    CertTool --> CertReq[certreq.exe]
    CertTool --> RequestFiles[(INF / CSR / CRT / RSP files)]
    CertTool --> CertStore[(Windows Cert Store)]

    ExportSplunk --> Helpers[CertTool.Helpers.psm1]
    ExportSplunk --> CertStore
    ExportSplunk --> TempFiles[(Temporary PFX / PEM files)]
    ExportSplunk --> SplunkFiles[(Splunk PEM / key files)]
    ExportSplunk --> Azure[(Azure IMDS + Key Vault)]

    Helpers --> DotNet[Add-Type C# NETSKeyExporter]
    Helpers --> AzModule[Az PowerShell module]
    DotNet --> Crypto[.NET X509 / RSA / ECDSA APIs]
```

## Entry Points

### `CertTool.ps1`

Primary certificate request generator.

Inputs:

- CA server/config string.
- certificate template name.
- hostname, domain, subject, and extra SANs.
- certificate store path.
- request/output directory.
- friendly name.
- `-GenerateOnly` switch for offline CSR generation.

Main output:

- `$hostName.inf`
- `$hostName.csr`
- `$hostName.crt` when submitted and retrieved.
- imported/accepted certificate in the target Windows certificate store.

### `Export-SplunkCert.ps1`

Certificate exporter for Splunk.

Inputs:

- hostname and domain for SAN lookup.
- optional certificate password.
- certificate store path.
- output directory.
- optional explicit thumbprint.
- optional CA name.

Main output:

- `$hostName_Splunk.pem`
- `$hostName_Splunk.key`

If no password is passed, the script tries Azure Managed Identity plus Azure Government Key Vault first, then prompts interactively. The PFX export always uses a password. If `-ExportUnencryptedKey` is passed, the script exports an unencrypted private key PEM.

## Major Functions

### `Test-AzModule`

Purpose:

- Detects loaded or installed Az modules.
- Optionally installs `Az` in the current user scope.
- Imports `Az.Accounts` when available.

Errors:

- Catches module validation/install failures.
- Returns `$false` instead of throwing.

### `Export-PfxToPem`

Purpose:

- Validates PFX path and key password requirements.
- Converts SecureString passwords to plain strings for .NET calls.
- Compiles a `NETSKeyExporter` C# type once per session.
- Exports private key and certificate PEM files.

Runtime branches:

- PowerShell 7+ / Core: uses modern .NET key export APIs and supports RSA and ECDSA.
- Windows PowerShell 5.1 / .NET Framework: manually encodes RSA keys and encrypted PKCS#8; ECC/ECDSA is rejected with a clear error.

Collapsed internals:

- ASN.1 DER encoding helpers.
- PKCS#1 / PKCS#8 wrapping helpers.
- AES/PBKDF2 encrypted private-key construction.

## Function Call Graph

```mermaid
flowchart TD
    CertToolEntry[CertTool.ps1 entry] --> AutoDetectCA[Auto-detect CA via certutil]
    CertToolEntry --> SelectTemplate[Select or prompt certificate template]
    CertToolEntry --> ParseTemplate[Parse template details]
    CertToolEntry --> BuildINF[Build INF with SAN extensions]
    BuildINF --> CertReqNew[certreq -new]
    CertReqNew --> GenerateOnly{GenerateOnly?}
    GenerateOnly -->|yes| OfflineDone[Print manual submit command and exit]
    GenerateOnly -->|no| CertReqSubmit[certreq -submit]
    CertReqSubmit --> WaitLoop[Poll certreq -retrieve]
    WaitLoop --> CertReqAccept[certreq -accept]
    CertReqAccept --> CleanupRequest[Remove request artifacts]

    ExportEntry[Export-SplunkCert.ps1 entry] --> ImportHelpers[Import CertTool.Helpers.psm1]
    ImportHelpers --> TestAz[Test-AzModule]
    TestAz --> PasswordSource{certPass supplied?}
    PasswordSource -->|no| KeyVault[Fetch password via Azure IMDS + Key Vault]
    PasswordSource -->|fallback| Prompt[Read-Host -AsSecureString]
    ExportEntry --> DetectCA[Detect CA via certutil]
    ExportEntry --> FindCert[Find cert by thumbprint or SAN/issuer/private key]
    FindCert --> ExportPfx[Export-PfxCertificate]
    ExportPfx --> ExportPem[Export-PfxToPem]
    ExportPem --> CompileType[Add-Type NETSKeyExporter]
    CompileType --> NetCrypto[.NET X509/Crypto export]
    ExportPem --> WriteSplunk[Write combined PEM and key]
    WriteSplunk --> CleanupTemp[Remove temporary directory]
```

## Main Control Flow

This diagram focuses on the primary `CertTool.ps1` path.

```mermaid
stateDiagram-v2
    [*] --> ParametersLoaded
    ParametersLoaded --> CADetected: caServer missing
    ParametersLoaded --> TemplateSelection: caServer supplied
    CADetected --> TemplateSelection

    TemplateSelection --> TemplateFromCA: online mode
    TemplateSelection --> TemplatePrompt: GenerateOnly mode
    TemplateFromCA --> TemplateParsed
    TemplatePrompt --> ManualTemplateSettings
    TemplateParsed --> RequestSettings
    ManualTemplateSettings --> RequestSettings

    RequestSettings --> OutputDirectoryReady
    OutputDirectoryReady --> InfWritten
    InfWritten --> CsrCreated

    CsrCreated --> OfflineComplete: GenerateOnly
    OfflineComplete --> [*]

    CsrCreated --> RequestSubmitted: online mode
    RequestSubmitted --> WaitingForApproval
    WaitingForApproval --> WaitingForApproval: cert not retrieved
    WaitingForApproval --> CertificateRetrieved
    CertificateRetrieved --> CertificateAccepted
    CertificateAccepted --> ArtifactsCleaned
    ArtifactsCleaned --> [*]
```

## Export Control Flow

```mermaid
stateDiagram-v2
    [*] --> HelpersLoaded
    HelpersLoaded --> PasswordReady: certPass provided
    HelpersLoaded --> AzCheck: certPass missing
    AzCheck --> KeyVaultFetch: Az available
    KeyVaultFetch --> PasswordReady: secret fetched
    KeyVaultFetch --> PromptPassword: fetch failed
    AzCheck --> PromptPassword: Az unavailable
    PromptPassword --> PasswordReady

    PasswordReady --> OutputDirectoryReady
    OutputDirectoryReady --> CertificateSelection
    CertificateSelection --> ThumbprintLookup: Thumbprint provided
    CertificateSelection --> StoreScan: Thumbprint missing
    StoreScan --> CandidateMatched: SAN + CA issuer match
    ThumbprintLookup --> CandidateMatched
    CandidateMatched --> TempPfxCreated
    TempPfxCreated --> PemConverted
    PemConverted --> SplunkPemWritten
    SplunkPemWritten --> TempCleaned
    TempCleaned --> [*]
```

## State Transitions

### `CertTool.ps1`

- `unconfigured` -> `ca resolved`: CA config provided or found with `certutil -dump`.
- `template unknown` -> `template selected`: template supplied, selected from CA list, or prompted in offline mode.
- `template selected` -> `request settings ready`: algorithm, key length, provider, exportability, subject, and SANs resolved.
- `request settings ready` -> `csr created`: INF written and `certreq -new` succeeds.
- `csr created` -> `offline complete`: `-GenerateOnly` exits after printing manual submit command.
- `csr created` -> `submitted`: `certreq -submit` returns request metadata.
- `submitted` -> `waiting`: request needs CA approval.
- `waiting` -> `retrieved`: `certreq -retrieve` creates the CRT.
- `retrieved` -> `accepted`: `certreq -accept` binds the issued cert to the private key.
- `accepted` -> `cleaned`: temporary request files removed.

### `Export-SplunkCert.ps1`

- `password missing` -> `password fetched`: Azure IMDS and Key Vault return the configured secret.
- `password missing` -> `password prompted`: Az unavailable or Key Vault fetch fails.
- `cert unknown` -> `cert selected`: explicit thumbprint match or SAN/issuer/private-key scan match.
- `cert selected` -> `pfx staged`: certificate exported to a temporary PFX.
- `pfx staged` -> `pem staged`: helper exports cert/key PEM files.
- `pem staged` -> `splunk files written`: combined PEM and key files are written to output directory.
- `splunk files written` -> `temp cleaned`: temporary working directory is removed in `finally`.

## Error Handling

- `CertTool.ps1` relies mostly on command failure visibility and explicit branch handling.
- Failed CA template discovery triggers offline generation mode.
- `-GenerateOnly` exits early after creating request files and showing the manual `certreq -submit` command.
- Certificate retrieval uses a polling loop and waits until the CRT file exists.
- `Export-SplunkCert.ps1` uses `try/catch/finally` around helper import, Azure password fetch, certificate search/export, and cleanup.
- Missing private-key certificates, missing thumbprints, and failed PEM conversion throw terminating errors.
- Temporary export files are removed even when export fails.
- `Export-PfxToPem` validates inputs, wraps C# compile errors, wraps conversion errors, and throws specific unsupported-key messages for PowerShell 5.1 ECC/ECDSA cases.
- `Test-AzModule` suppresses most failures and reports availability with a Boolean.

## External Dependencies

- Windows certificate enrollment tools: `certutil.exe`, `certreq.exe`.
- Windows certificate provider: `Cert:\LocalMachine\My` by default.
- PowerShell certificate cmdlets: `Export-PfxCertificate`; `certreq -accept` handles certificate import/binding.
- Optional Az PowerShell module: `Az`, `Az.Accounts`.
- Azure Managed Identity endpoint: `http://169.254.169.254/metadata/identity/oauth2/token`.
- Azure Government Key Vault REST endpoint for the hardcoded Splunk certificate password secret.
- .NET cryptography APIs through `Add-Type` compiled C#.
- No OpenSSL dependency in current implementation.

## Scheduled And Background Tasks

No scheduled tasks, services, background jobs, or persistent daemons are defined.

The only long-running behavior is foreground polling in `CertTool.ps1`:

- sleeps for 60 seconds between `certreq -retrieve` attempts.
- exits when the certificate file appears.

## File Interactions

### `CertTool.ps1`

- Creates output directory when missing.
- Writes INF request configuration.
- Writes CSR through `certreq -new`.
- Writes CRT through CA retrieval.
- Removes INF, CSR, RSP, and CRT cleanup artifacts after accept.
- Reads/writes the Windows certificate store through `certreq`.

### `Export-SplunkCert.ps1`

- Creates output directory when missing.
- Reads certificates from the configured certificate store.
- Creates a temp directory under `$env:TEMP`.
- Writes temporary PFX, key PEM, and cert PEM files.
- Writes Splunk combined PEM and standalone key files.
- Removes the temporary directory in cleanup.

### `CertTool.Helpers.psm1`

- Reads PFX files.
- Writes key and certificate PEM files.
- Compiles an in-memory C# helper type; no generated source file is written.

## Network Interactions

- `CertTool.ps1` talks to the configured Microsoft CA through `certutil` and `certreq`.
- `Export-SplunkCert.ps1` may call Azure IMDS and Azure Government Key Vault when `-certPass` is omitted.
- No direct HTTP listener, socket server, or inbound network behavior exists.
