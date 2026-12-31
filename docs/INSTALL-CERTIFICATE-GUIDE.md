# How to Trust the Freefall v0.6.0 Self-Signed Certificate

Freefall v0.6.0 (`Freefall-windows-x64.msi`) is a 1:1 Windows rebuild of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) tag `v0.6.0` (commit `fa158a33c32015ba89e0bc81e23e38678ca09824`), signed with a **self-signed Authenticode certificate** instead of a paid commercial Certificate Authority (CA) certificate.

Because the certificate is self-signed, Windows does not trust it by default. Installing the **public** certificate (`Freefall-v0.6.0-SelfSigned.cer`) lets Windows verify that the MSI installer has not been modified since it was built and signed.

> **Security note:** Only the public certificate (`.cer` / `.pem`) is ever published or installed. Never import a `.pfx`, `.p12`, or private key file.

---

## Step 1: Download the Public Certificate and MSI

From the `v0.6.0-signed` GitHub Release, download:
- `Freefall-v0.6.0-SelfSigned.cer` (public certificate)
- `Freefall-windows-x64.msi` (signed Windows installer)
- `SHA256SUMS.txt` (optional, to verify file hashes before installing)

You can check the SHA-256 hash of any downloaded file in PowerShell:

```powershell
Get-FileHash .\Freefall-windows-x64.msi -Algorithm SHA256
Get-FileHash .\Freefall-v0.6.0-SelfSigned.cer -Algorithm SHA256
```

Compare the output against `SHA256SUMS.txt`.

---

## Step 2: Install the Public Certificate

**Before importing, obtain the SHA-256 fingerprint from the publisher through a separate authenticated channel. Compare all 64 hex digits with the hash of the downloaded DER .cer file. Stop if the fingerprint is missing or differs. A checksum on the same release cannot establish identity. Root trust affects other software too.**

Choose **either** the Windows GUI method or the PowerShell method below.

### Option A: Windows GUI (Certificate Import Wizard)

1. Double-click `Freefall-v0.6.0-SelfSigned.cer`.
2. In the Certificate window, click **Install Certificate...**.
3. Choose **Current User** and click **Next**.
4. Select **Place all certificates in the following store**, then click **Browse...**.
5. Select **Trusted Root Certification Authorities**, click **OK**, then click **Next**.
6. Click **Finish**.
7. When Windows shows a security warning asking if you want to install the certificate, verify the thumbprint matches the published evidence and click **Yes**.

### Option B: PowerShell

Use a standard user session. Enter the independently obtained fingerprint without spaces.

```powershell
$expected = Read-Host "SHA-256 fingerprint from the independent channel"
$file = ".\Freefall-v0.6.0-SelfSigned.cer"
if ($expected -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) {
    throw "Unverified certificate. Import cancelled."
}
Import-Certificate -FilePath $file -CertStoreLocation Cert:\CurrentUser\Root
```

---

## Step 3: Verify the MSI Signature and Install

Before running the installer, confirm that Windows reports the Authenticode signature as `Valid`:

```powershell
Get-AuthenticodeSignature .\Freefall-windows-x64.msi | Format-List Status, StatusMessage, SignerCertificate
```

You should see `Status : Valid`. Once verified, double-click `Freefall-windows-x64.msi` (or run `msiexec /i .\Freefall-windows-x64.msi`) to install Freefall.

---

## How to Remove the Certificate Later

If you ever want to remove trust for this certificate:

- **GUI:** Press `Win + R`, run `certlm.msc` (for Local Machine) or `certmgr.msc` (for Current User), look under **Trusted Root Certification Authorities → Certificates** and **Trusted Publishers → Certificates**, right-click the Freefall self-signed certificate, and click **Delete**.
- **PowerShell** — Use the exact SHA-1 thumbprint of the certificate you imported.
  ```powershell
  $id = Read-Host "Certificate thumbprint"
  if ($id -match '^[0-9a-fA-F]{40}$') { Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$id" -Confirm }
  ```
