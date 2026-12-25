# Post-Quantum Secure Healthcare File Storage and Sharing Using ML-KEM and ML-DSA

**Team No.:** 355 (`TEAMNO355`)  
**Institution:** Saveetha Engineering College, Department of Computer Science and Engineering  
**Team Members:** Adithya Sivakumar (212224040013), Dheebash Sai R (212224040075), Hemanth Kumar S (212224040115)  
**Guide:** Dr. Caleb Daniel R  

> **Academic Prototype Notice:** This application is an educational proof-of-concept using **synthetic healthcare documents only**. It is **not** a zero-knowledge platform, production hospital information system, or clinically/HIPAA-certified system.

---

## 1. Project Overview

Healthcare records require long-term confidentiality, integrity, authenticity, and controlled access. Classical public-key cryptography (RSA and ECC) faces long-term risk from Shor's algorithm on sufficiently capable quantum computers—including the *harvest-now, decrypt-later* threat.

**PqHealthVault** implements a hybrid post-quantum secure file storage and sharing web application in **ASP.NET Core 10 (C# / Razor Pages)** using NIST-standardized post-quantum cryptography—**not machine learning**:

- **AES-256-GCM** (NIST FIPS 197): Efficient authenticated encryption for bulk document payloads using a fresh 256-bit DEK and unique 96-bit nonce per document version.
- **ML-KEM-768** (NIST FIPS 203, derived from CRYSTALS-Kyber): Post-quantum key encapsulation establishing recipient-specific shared secrets.
- **ML-DSA-65** (NIST FIPS 204, derived from CRYSTALS-Dilithium): Post-quantum digital signatures verifying authenticity and detecting tampering of ciphertext and canonical protected metadata.
- **HKDF-SHA256** (RFC 5869): Key derivation with explicit domain/context separation binding document ID, version ID, recipient ID, and KEM key ID.
- **Authenticated Key Wrapping:** Each recipient receives an independent AES-256-GCM-wrapped copy of the DEK without duplicating the encrypted document file.

---

## 2. Technology Stack

| Layer / Component | Technology | Version / Notes |
| --- | --- | --- |
| Backend & Web UI | ASP.NET Core Razor Pages (C#) | .NET 10.0 (`net10.0`) |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js | Responsive light clinical-teal UI |
| Authentication | ASP.NET Core Identity | PBKDF2 password hashing, lockout, RBAC |
| Database & ORM | SQLite + Entity Framework Core | EF Core 10 with code-first migrations |
| Post-Quantum Crypto | `BouncyCastle.Cryptography` | `2.7.0` (`MLKemEncapsulator` / `MLKemDecapsulator`, `MLDsaSigner`) |
| Symmetric & KDF | Native .NET `System.Security.Cryptography` | `AesGcm` & `HKDF` (SHA-256) |
| Testing | xUnit + `WebApplicationFactory` | Unit, security/negative, restart, and HTTP integration tests |
| Deployment | Docker (`Dockerfile`, `docker-compose.yml`) | Persistent `/data` volume, configurable paths & secrets |

---

## 3. System Architecture (Modular Monolith)

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Presentation Layer (Razor Pages, Bootstrap 5, Chart.js, native <dialog>)│
│ Login · Register · Dashboard · Upload · My Docs · Details · Share ·     │
│ Shared With Me · Manage Access/Revoke · Audit · Performance · Admin     │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Application Layer (Services/)                                           │
│ DocumentService · SharingService · KeyManagementService · AuditService  │
│ PerformanceService · FileValidationService · RBAC & CSRF Enforcement    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Cryptographic Layer (Cryptography/)                                     │
│ AesGcmService · MlKemService · MlDsaService · HkdfService               │
│ KeyWrappingService · LocalMasterKeyPrivateKeyProtector                  │
│ CanonicalMetadataBuilder (length-prefixed deterministic binary schema)  │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Storage Layer (Data/ & Storage/)                                        │
│ SQLite (EF Core Identity, Keys, Versions, Shares, Audit, Metrics)       │
│ LocalEncryptedFileStorageService (outside wwwroot, GUID blob keys)      │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Highlights
- **Single encrypted blob per version:** Sharing adds a compact `RecipientKeyRecord` pointing to the existing ciphertext file—zero blob duplication.
- **Immutable signed metadata:** Sharing and revocation state are intentionally excluded from `CanonicalMetadataBuilder.BuildSignaturePayload(...)`, so granting or revoking recipients never invalidates the original ML-DSA-65 signature.
- **Least-privilege Administrator role:** Administrators manage user accounts, roles, and system-wide audit logs, but **do not** automatically receive permission to decrypt documents owned by other users.
- **Cross-platform key protection:** `LocalMasterKeyPrivateKeyProtector` wraps user ML-KEM/ML-DSA private keys with AES-256-GCM + AAD binding `(userId, keyId, algorithm, keyPurpose)` using a persistent 256-bit master KEK loaded from `Security:MasterKeyBase64` (or auto-generated at `Security:KeyStorePath/master.key` outside `wwwroot`). Works identically on Windows, Linux, and Docker without Windows-only DPAPI dependencies.

---

## 4. Cryptographic Workflows

### A. User Registration & Key Provisioning
1. Validates input; rejects privileged roles (`Administrator`) from public self-registration.
2. Creates Identity user with strong password policy (8+ chars, upper, lower, digit, symbol).
3. Generates independent **ML-KEM-768** and **ML-DSA-65** key pairs.
4. Stores public keys, key IDs, and SHA-256 fingerprints in the database.
5. Protects private keys with AES-256-GCM using the persistent master KEK; private keys are never returned to the browser, written to logs, or stored unprotected.

### B. Document Upload (or New Version)
1. Authenticate user and enforce role check (`Doctor` or `LabStaff`).
2. Validate file extension allowlist, size limit (25 MB), and format magic bytes.
3. Generate fresh random **256-bit DEK** and **96-bit AES-GCM nonce**.
4. Encrypt file bytes with **AES-256-GCM** and immutable version AAD (`documentId`, `versionId`, `versionNumber`, `ownerId`, `contentType`, `extension`, `originalSizeBytes`).
5. Encapsulate a shared secret using the owner's **ML-KEM-768** public key.
6. Derive a 256-bit KEK using **HKDF-SHA256** with random 32-byte salt and domain-separated `info`.
7. Wrap the DEK with **AES-256-GCM** using a separate nonce and wrap AAD.
8. Sign canonical protected metadata + ciphertext SHA-256 digest using the uploader's **ML-DSA-65** private key.
9. Store ciphertext outside `wwwroot` under a validated shard/GUID path (`ab/<doc>_<ver>.enc`). Zero plaintext is persisted.
10. Persist `Document`, `DocumentVersion`, `CryptoMetadata`, and owner `RecipientKeyRecord`.
11. Record audit event and genuine `Stopwatch` timings (primitive + end-to-end).

### C. Secure Sharing
1. Verify requester is the document owner.
2. Verify the original ML-DSA-65 signature before re-wrapping.
3. Recover the existing DEK using the owner's protected ML-KEM-768 private key.
4. Encapsulate a fresh shared secret using the recipient's **ML-KEM-768** public key.
5. Derive a recipient-specific KEK via **HKDF-SHA256** and wrap the DEK with a distinct nonce.
6. Create a new `RecipientKeyRecord` and `SharePermission` referencing the same encrypted blob.

### D. Secure Download
1. Authenticate requester and verify ownership or active, non-expired `SharePermission` with active `RecipientKeyRecord`.
2. Retrieve encrypted blob and cryptographic metadata.
3. **Verify ML-DSA-65 signature BEFORE decapsulation or decryption.** Reject immediately if invalid.
4. Decapsulate shared secret with requester's protected **ML-KEM-768** private key.
5. Derive KEK via **HKDF-SHA256** and unwrap DEK via authenticated decryption.
6. Decrypt and authenticate ciphertext via **AES-256-GCM**.
7. Return plaintext with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and record audit + timing metrics.

---

## 5. Project Structure

```text
PqHealthVault.slnx
Dockerfile
docker-compose.yml
.dockerignore
.gitignore
.env.example
samples/                          # Synthetic healthcare demo files (CBC txt, vitals csv)
src/PqHealthVault.Web/
  Cryptography/                   # AES-GCM, ML-KEM-768, ML-DSA-65, HKDF, Wrap, Protector, CanonicalBuilder
  Data/                           # ApplicationDbContext, DbInitializer
  Data/Migrations/                # EF Core SQLite migrations
  Models/                         # Identity user, keys, documents, versions, shares, audit, metrics
  Pages/                          # Razor Pages (Account, Documents, Audit, Performance, Admin)
  Services/                       # Document, Sharing, KeyManagement, Validation, Audit, Performance
  Storage/                        # IFileStorageService + LocalEncryptedFileStorageService
  wwwroot/                        # Bootstrap overrides, clinical-teal CSS, accessible JS
  Program.cs                      # DI, Identity, Data Protection, security headers, /health
  appsettings.json
tests/PqHealthVault.Tests/
  CryptographyUnitTests.cs        # FIPS 203/204/197/HKDF primitive & tamper tests
  EndToEndWorkflowTests.cs        # Full lifecycle, restart persistence, revocation, path traversal
  WebIntegrationTests.cs          # WebApplicationFactory auth redirect, headers, /health tests
```

---

## 6. Prerequisites

- **.NET 10 SDK** (`10.0.x`) — verify with `dotnet --version`
- Optional: **Docker Desktop** (for containerized deployment testing)
- Optional: **Git** (for version control)

---

## 7. Quick Start (Local Execution)

1. **Clone the repository** and enter the directory:
   ```bash
   git clone <YOUR_GITHUB_REPO_URL>
   cd "Mini Project"
   ```

2. **Restore & build:**
   ```bash
   dotnet restore
   dotnet build
   ```

3. **Run the application** (EF Core migrations run automatically on startup; Development mode seeds 4 synthetic demo accounts and 2 encrypted sample documents):
   ```bash
   dotnet run --project src/PqHealthVault.Web
   ```

4. **Open in browser:** Navigate to the printed `http://localhost:<port>` or `https://localhost:<port>` URL.

### Optional: Manual EF Core Migration Command
Migrations are applied automatically in `DbInitializer.InitializeAsync`, and you can also apply them explicitly:
```bash
dotnet ef database update --project src/PqHealthVault.Web
```

---

## 8. Demonstration Walkthrough (Review 2)

When running in Development (`Security:SeedDemoData = true`), these **synthetic demo accounts** are available (default demo password: `PqDemo!2026`, overridable via `Security__DemoPassword`):

| Role | Email | Capabilities |
| --- | --- | --- |
| Doctor | `doctor@pqhealth.local` | Upload, version, share, revoke own docs, verify signatures |
| Lab Staff | `lab@pqhealth.local` | Upload diagnostic reports, share with doctors/recipients |
| Authorized Recipient | `recipient@pqhealth.local` | View & download documents explicitly shared with them |
| Administrator | `admin@pqhealth.local` | Manage users/roles & view all audit logs (cannot decrypt others' docs) |

Suggested demo flow:
1. Sign in as **Lab Staff** (`lab@pqhealth.local`), inspect the seeded synthetic CBC report (`Details`), click **Verify ML-DSA Signature**, and upload a new sample file from `samples/`.
2. Open **Share**, grant access to **Authorized Recipient** (`recipient@pqhealth.local`), noting zero ciphertext duplication.
3. Sign in as **Authorized Recipient**, open **Shared With Me**, and download the decrypted file byte-for-byte.
4. Sign in as **Administrator**, confirm user management and full audit trail work, and confirm trying to access another user's `/Documents/Download/{versionId}` returns **403 Access Denied**.
5. Sign back in as owner, open **Manage Access**, click **Revoke**, confirm in the modal dialog, and verify the recipient can no longer download.
6. Open **Performance Dashboard**, click **Run Live Benchmark (1 KB / 64 KB / 512 KB)** to measure real live `Stopwatch` timings and view Chart.js visualizations separating primitive latencies from end-to-end application latency.

---

## 9. Automated Testing

Run the full xUnit test suite:
```bash
dotnet test tests/PqHealthVault.Tests/PqHealthVault.Tests.csproj --verbosity normal
```

Tests verify:
- ML-KEM-768 keygen, encapsulation, decapsulation, and wrong-key implicit rejection
- ML-DSA-65 keygen, signing, valid verification, and rejection of modified message/signature/wrong key
- AES-256-GCM round-trip and rejection of tampered ciphertext or AAD
- HKDF-SHA256 context separation preventing cross-recipient DEK unwrap
- Full upload → share → download → restart persistence → revoke → tamper rejection lifecycle
- Administrator least-privilege denial and unauthorized user denial
- File validation (extension, PDF magic bytes, empty file) and path traversal protection
- Audit log hygiene (no plaintext leaked) and genuine performance metric recording
- HTTP `/health`, auth redirects, security headers, and absence of `Administrator` option in public registration

---

## 10. Deployment Compatibility (Docker / Render / Railway)

The project includes a multi-stage `Dockerfile`, `.dockerignore`, and `docker-compose.yml` configured with:
- Non-root container execution
- Persistent `/data` volume holding SQLite DB, encrypted blobs, master keystore, and Data Protection keys
- Configurable environment variables (`ConnectionStrings__DefaultConnection`, `Storage__EncryptedFilesPath`, `Security__KeyStorePath`, `Security__MasterKeyBase64`, `Security__SeedDemoData`)
- Readiness probe endpoint at `GET /health`

```bash
# Example Docker Compose run (requires Docker installed locally)
cp .env.example .env
# Set PQHV_MASTER_KEY_BASE64 in .env
docker compose up --build
```

> **Note:** Cloud deployment (Render / Railway) has **not** been executed or claimed as tested in this environment; Docker build has been prepared for future deployment.

---

## 11. Security Model & Limitations

- **Server-side academic prototype, not zero-knowledge:** The server holds protected private keys wrapped by the server-side master KEK (`LocalMasterKeyPrivateKeyProtector`) and performs encryption/decryption during authenticated requests. In production, replace `IPrivateKeyProtector` with an HSM or cloud KMS (e.g., Azure Key Vault, AWS KMS, HashiCorp Vault) and consider client-side key custody if zero-knowledge storage is required.
- **Revocation limitation:** Revoking a sharing permission blocks future server-mediated downloads, but **cannot erase plaintext copies** already downloaded by a recipient prior to revocation. Re-encrypting as a new document version (with a fresh DEK) protects future updates.
- **Local master key file:** If `Security:MasterKeyBase64` is not set, a local `App_Data/keystore/master.key` file is auto-generated for local convenience. Back it up securely or set `Security__MasterKeyBase64` via a secrets manager—losing it renders protected private keys unrecoverable.
- **Synthetic data only:** Do not upload real Protected Health Information (PHI) or clinical records.
- **Not clinically certified:** No HIPAA, GDPR, or medical-device certification is claimed.
