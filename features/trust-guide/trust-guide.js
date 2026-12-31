import { safeUrl, badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatTimestamp } from '../../shared/format.js';

function makeCodeBlock(codeText, copyLabel) {
  return el('div', {}, [
    el('div', { className: 'filter-bar' }, [
      copyButton(codeText, copyLabel),
    ]),
    el('pre', { className: 'log-viewer', text: codeText }),
  ]);
}

function makeCertField(label, value, copyable = false) {
  const hasValue = Boolean(value && String(value).trim());
  const display = hasValue ? String(value) : 'Pending Windows signing run';
  return [
    el('dt', { text: label }),
    el('dd', {}, [
      el('span', { className: hasValue ? 'hash' : 'muted', text: display }),
      copyable && hasValue ? [' ', copyButton(display, `Copy ${label}`)] : null,
    ]),
  ];
}

/** Render the Windows GUI and PowerShell certificate trust guide with live metadata. */
export function renderTrustGuide(container, data) {
  if (!container) return;
  clear(container);

  const evidence = data?.evidence ?? data ?? {};
  const cert = evidence?.certificate ?? {};
  const release = evidence?.release ?? {};

  const cerFilename = 'Freefall-v0.6.0-SelfSigned.cer';
  const msiFilename = 'Freefall-windows-x64.msi';
  const cerUrl = safeUrl(release.cert_cer_url);
  const pemUrl = safeUrl(release.cert_pem_url);
  const hasCertMetadata = Boolean(cert.thumbprint_sha1 || cert.sha256_fingerprint || cert.subject);

  container.append(
    el('p', { className: 'section-kicker', text: 'Certificate Trust Guide' }),
    el('h2', { text: 'Verify the Certificate Before Import' }),
    el('p', {
      className: 'section-intro',
      text: 'Before importing, obtain the SHA-256 fingerprint from the publisher through a separate authenticated channel. Compare all 64 hex digits with the hash of the downloaded DER .cer file. Stop if the fingerprint is missing or differs. A checksum on the same release cannot establish identity. Root trust affects other software too. Never import a private key.',
    }),
    makeCodeBlock('Get-FileHash .\\Freefall-v0.6.0-SelfSigned.cer -Algorithm SHA256', 'Copy Hash Command'),
    el('p', { text: 'Because this MSI is signed with a self-signed Authenticode certificate instead of a paid commercial CA, Windows will not trust it until you import the public .cer file. Never import a .pfx, .p12, or private key.',
    }),
  );

  const certCard = el('article', { className: 'trust-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: 'Live Certificate Identity' }),
        el('p', { text: 'Match this subject and thumbprint when Windows prompts you to confirm trust.' }),
      ]),
      badge(hasCertMetadata ? 'Certificate Recorded' : 'Pending Build', hasCertMetadata ? 'pass' : 'na'),
    ]),
    el('dl', { className: 'data-list' }, [
      ...makeCertField('Subject', cert.subject, true),
      ...makeCertField('Thumbprint (SHA-1)', cert.thumbprint_sha1, true),
      ...makeCertField('Fingerprint (SHA-256)', cert.sha256_fingerprint, true),
      ...makeCertField('Algorithm', cert.algorithm || 'RSA / SHA-256 Authenticode', false),
      ...makeCertField('Valid From', cert.not_before ? formatTimestamp(cert.not_before) : '', false),
      ...makeCertField('Valid Until', cert.not_after ? formatTimestamp(cert.not_after) : '', false),
      el('dt', { text: 'Public Cert Files' }),
      el('dd', {}, [
        cerUrl
          ? el('a', { href: cerUrl, target: cerUrl.startsWith('http') ? '_blank' : undefined, rel: cerUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: cerFilename })
          : el('span', { className: 'mono', text: cerFilename + ' (unavailable)' }),
        ' · ',
        pemUrl
          ? el('a', { href: pemUrl, target: pemUrl.startsWith('http') ? '_blank' : undefined, rel: pemUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: 'Freefall-v0.6.0-SelfSigned.pem' })
          : el('span', { className: 'mono', text: 'Freefall-v0.6.0-SelfSigned.pem (unavailable)' }),
      ]),
    ]),
  ]);

  const guiCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option A: Windows GUI (Certificate Import Wizard)' }),
    el('p', { text: 'Continue only if the independent SHA-256 fingerprint matched.' }),
    el('ol', {}, [
      el('li', { text: `Double-click ${cerFilename} and choose Install Certificate...` }),
      el('li', { text: 'Select Current User, then click Next.' }),
      el('li', { text: 'Choose Place all certificates in the following store -> Browse... -> Trusted Root Certification Authorities.' }),
      el('li', { text: 'Click Finish and verify the thumbprint in the Windows security prompt matches the live thumbprint above before clicking Yes.' }),
    ]),
  ]);

  const userPs = String.raw`$expected = Read-Host "SHA-256 fingerprint from the independent channel"
$file = ".\Freefall-v0.6.0-SelfSigned.cer"
if ($expected -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) {
    throw "Unverified certificate. Import cancelled."
}
Import-Certificate -FilePath $file -CertStoreLocation Cert:\CurrentUser\Root`;

  const verifyPs = `Get-AuthenticodeSignature .\\${msiFilename} | Format-List Status, StatusMessage, SignerCertificate`;

  const psCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option B: PowerShell (Import-Certificate)' }),
    el('p', { text: 'Use a standard user session. Enter the independently obtained fingerprint without spaces.' }),
    makeCodeBlock(userPs, 'Copy CurrentUser PowerShell'),
    el('h3', { text: 'Verify Signature Before Installing' }),
    makeCodeBlock(verifyPs, 'Copy Verify Command'),
    el('p', {
      text: 'Expected result: Status : Valid. To remove trust later, open certlm.msc or certmgr.msc and delete the Freefall certificate from Trusted Root Certification Authorities and Trusted Publishers.',
    }),
  ]);

  container.append(
    certCard,
    el('div', { className: 'trust-grid' }, [guiCard, psCard]),
  );
}
