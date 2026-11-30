# Medimo: Personal Health Record

**Group 9 | Information Security (I)**

## Team Members

| No. | Student Name | Student ID |
|---:|---|---|
| 1 | Adelia Tanalina Yumna | 5025241078 |
| 2 | Almira Nayla Felisitha | 5025241014 |
| 3 | Embun Nabila Azzahra Rasendrya | 5025241009 |
| 4 | Nuha Usama Okbah | 5025241005 |

**Lecturer:** Dr. Baskoro Adi Pratomo, S.Kom., M.Kom., Ph.D.

**Course:** Information Security

---

## Project Overview

Medimo is a web-based Personal Health Record (PHR) application that allows users to securely store and manage their personal health information in one place.

This repository contains **Assignment 3: digital signatures for PDF documents**. A patient often has to hand over a document, such as a referral letter or a lab result, and the receiver needs to know who handed it over and that it was not changed afterwards. Medimo lets a user sign an uploaded PDF with their own key, saves the signed PDF as a new archive, and lets anyone with the PDF check the signature, in Medimo or in a third-party PDF reader such as Adobe Acrobat Reader.

Assignment 3 builds on the encrypted storage from Assignment 1 and the data sharing from Assignment 2. Those features are documented in their own repositories, linked at the end of this file.

## Features

- **Signing key:** Each user has a separate RSA-3072 signing key with a self-signed X.509 certificate, shown on **My keys**. It is created automatically the first time the user signs, or manually with a button. The certificate can be downloaded as a `.cer` file.
- **Signing a document:** On the dashboard or the **Sign Document** page, the user signs a PDF archive from the identity or document category by entering their password. The signed PDF is saved as a new archive named `<original name>-ttd.pdf`. The original archive is never changed.
- **Embedded signature:** The signature is stored inside the PDF itself as a standard PDF signature (`adbe.pkcs7.detached`), together with the signer's certificate, the signing time, and a fixed signing statement.
- **Verification:** A PDF can be verified from the **Verify PDF** page (upload any PDF), from an archive on the dashboard, or from data shared with the user. Medimo shows whether the signature is valid, who signed it and when, or why it fails.
- **Signed labels:** Signed archives are marked on the access request and shared data pages, so the receiver knows the document carries a signature.
- **Third-party verification:** Signed PDFs open in Adobe Acrobat Reader, which detects the signature and reports whether the document was changed after signing.
- **Audit log:** Key generation, signing, and every verification result are recorded without any document content.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript, Jinja |
| Database | SQLite |
| Digital signature | RSASSA-PKCS1-v1_5 with SHA-256 (RSA-3072 signing key) |
| Certificate and signature format | X.509 v3, CMS SignedData (DER), built in the project |
| Key generation, hashing, private key encryption | PyCryptodome |
| Private key protection | scrypt (N=2^17, r=8, p=1) |
| PDF reading and writing | pypdf |

## Digital Signature Design

| Part | Design |
|---|---|
| Signing key | A separate RSA-3072 key pair, not the Assignment 2 encryption key. The private key is encrypted with a key derived from the login password using scrypt and its own random salt, and has its own five-attempt lockout. |
| Certificate | Self-signed X.509 v3 certificate with the username as the common name and `Medimo` as the organization, valid for 730 days. After it expires, Medimo refuses to sign with that key. |
| Signature scheme | RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017). The encoding (EMSA-PKCS1-v1_5), signing, and verification logic are written in the project. PyCryptodome is used only for key generation, SHA-256, and private key encryption. |
| What is signed | The SHA-256 digest of the whole PDF except the signature value, as given by the PDF `/ByteRange`. The digest, content type, and signing time are placed in CMS signed attributes, and those attributes are what the RSA key signs. |
| Embedding | The signature is added as an incremental update, so the original bytes of the PDF stay unchanged. The update ends with a complete cross-reference section so that third-party readers can find the signature. |
| Encoding | DER, X.509, and CMS structures are encoded and parsed by the project's own code (`der.py`, `certificate.py`, `cms.py`). |
| Signer identity | Medimo identifies the signer by the SHA-256 fingerprint of the certificate's public key, looked up among the registered signing keys, not by the name written in the certificate. |
| Storage | The signed PDF is encrypted at rest like any other archive (three copies with AES, DES, and RC4). The signature record (signer, fingerprint, document digest, signing time) is saved in the same database transaction. |

### Verification Results

| Result | Meaning |
|---|---|
| Valid | The document is unchanged and was signed by a registered Medimo user. The signer's username and the signing time (WIB) are shown. |
| Modified | The signature is valid, but content was added to the PDF after it was signed. |
| Unknown signer | The signature is mathematically valid, but the key does not belong to any registered Medimo user. |
| No signature | The PDF has no digital signature. |
| Unsupported | The PDF uses a signature format Medimo does not support, such as a different hash algorithm or key size. |
| Invalid | The signature or the signed content was changed, or the signature is malformed. |

## Security Considerations and Limitations

Medimo is an academic prototype, not a production-ready medical records platform. It should not be used with real patient information or exposed publicly without further security review and testing.

- **Certificates are self-signed.** Third-party readers such as Adobe Acrobat Reader cannot confirm the signer's identity on their own and show the signature validity as unknown until the user trusts the certificate manually.
- **No signing key renewal or revocation.** After the certificate expires the user cannot sign new documents, and there is no certificate revocation list or timestamping service.
- **Only one invisible signature per document.** Medimo does not add a visible signature appearance, and a PDF that already has a signature cannot be signed again.
- **Limited signature formats.** Medimo verifies only `adbe.pkcs7.detached` signatures with SHA-256 and RSA keys between 2048 and 4096 bits. Other formats are reported as unsupported.

Use dummy data when running or demonstrating this project.

## Getting Started

### Prerequisites

- Python 3.12 or a compatible Python version
- Git
- PowerShell on Windows, or an equivalent terminal on other operating systems

### 1. Clone the Repository

```bash
git clone https://github.com/embunabila/InformationSecurity_Task-3_Group-9.git
cd InformationSecurity_Task-3_Group-9
```

### 2. Create and Activate a Virtual Environment

On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, you can allow activation scripts for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### 4. Initialize the Database

```powershell
python db.py
```

Run this again after deleting `medimo.db`; otherwise registering or logging in fails because the tables do not exist.

### 5. Configure the Environment Variables

Generate a persistent Flask session secret and master key for local development:

```powershell
python -c "import secrets; from pathlib import Path; p=Path('.env.local'); p.write_text('SECRET_KEY='+secrets.token_hex(32)+'\nMASTER_KEY='+secrets.token_hex(32)+'\n', encoding='utf-8') if not p.exists() else print('Keys already exist; keeping the existing file.')"
```

Load the variables into the current PowerShell session:

```powershell
Get-Content .env.local | ForEach-Object {
    $name, $value = $_ -split '=', 2
    [Environment]::SetEnvironmentVariable($name, $value, 'Process')
}
```

**Important:**

- Keep `.env.local` private and never commit it to GitHub.
- Keep the same master key when reopening existing encrypted records.
- Do not regenerate the key if you need to access previously stored data.
- Store the keys securely and ensure `.env.local` is excluded from version control.

### 6. Run the Application

```powershell
python app.py
```

Open the application in your browser:

[http://127.0.0.1:5000](http://127.0.0.1:5000)

Register an account, log in, and use dummy information to explore the application.

### Trying the PDF Signature Feature

1. Log in and upload a dummy PDF in the **Identity** or **Document** category.
2. Click **Tandatangani (PDF)** on that archive, or open **Sign Document** and choose the document. Enter your login password and confirm. A signing key is created automatically if you do not have one yet.
3. A new archive named `<original name>-ttd.pdf` appears on the dashboard. Click **Verifikasi** on it to see the result.
4. Download the signed PDF and upload it on **Verify PDF**. Change the PDF afterwards (for example, add a comment in a PDF reader and save it) and verify it again to see the result change.
5. To check the signature in Adobe Acrobat Reader, open the signed PDF and look at the **Signature Panel**. To trust the signer, download the certificate from **My keys** and add it to Adobe's trusted certificates.

## Running Tests

Run the test suite from the project root:

```powershell
python -m unittest discover -s tests -v
```

The Assignment 3 tests cover DER encoding, certificates, CMS, RSASSA-PKCS1-v1_5 signing and verification, signing key storage and locking, PDF signing with real PDFs created by Word and Chrome (`tests/fixtures/`), the signing and verification pages, and attack cases such as changed content, moved signatures, fake certificates with the same name, and unsupported hash algorithms. `tests/test_signing_integration.py` signs and verifies PDFs end to end without mocks.

Some certificate and CMS tests compare the output with the `openssl` command. They are skipped when `openssl` is not installed.

## Project Structure

Files added for Assignment 3:

```text
InformationSecurity_Task-3_Group-9/
├── der.py                 # DER encoder and decoder
├── certificate.py         # X.509 v3 self-signed certificates
├── cms.py                 # CMS SignedData for PDF signatures
├── signing_keys.py        # Signing keys, RSASSA-PKCS1-v1_5 signing and verification
├── pdf_sign.py            # Signature placeholder, embedding, and sign_pdf
├── pdf_verify.py          # Reading and verifying PDF signatures
├── document_signing.py    # PDF validation and signing an archive
├── sign_routes.py         # Sign Document page and signing route
├── verify_routes.py       # Verify PDF page and archive verification
├── templates/
│   ├── sign.html          # Sign Document page
│   └── verify.html        # Verify PDF page and verification results
└── tests/
    └── fixtures/          # Real PDFs created by Word and Chrome
```

`db.py`, `keys_routes.py`, `request_routes.py`, `access_routes.py`, `share_errors.py`, `app.py`, and `static/js/archives.js` were also extended for signing keys, the signature tables, signed labels, and the dashboard buttons.

## Academic Context

This project was developed by **Group 9** for the **Information Security (I)** course.

**Lecturer:** Dr. Baskoro Adi Pratomo, S.Kom., M.Kom., Ph.D.

**Repository:** [InformationSecurity_Task-3_Group-9](https://github.com/embunabila/InformationSecurity_Task-3_Group-9)

**Assignment 2 repository (data sharing):** [InformationSecurity_Task-2_Group-9](https://github.com/embunabila/InformationSecurity_Task-2_Group-9)

**Assignment 1 repository (encrypted storage):** [InformationSecurity_Task-1_Group-9](https://github.com/embunabila/InformationSecurity_Task-1_Group-9)