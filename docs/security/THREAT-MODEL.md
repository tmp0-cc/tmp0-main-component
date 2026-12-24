# tmp0.cc Threat Model

> Version 1.3 | December 2026
> Classification: Public

This document provides a comprehensive threat model analysis for tmp0.cc using both **STRIDE** (security threats) and **LINDDUN** (privacy threats) frameworks.

---

## Table of Contents

1. [System Overview](#system-overview)
2. [Trust Boundaries](#trust-boundaries)
3. [STRIDE Analysis](#stride-analysis)
4. [LINDDUN Analysis](#linddun-analysis)
5. [Attack Surface Summary](#attack-surface-summary)
6. [Mitigations Matrix](#mitigations-matrix)

---

## System Overview

### Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              CLIENT (Browser)                                │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  crypto.js: Argon2id KDF → AES-256-GCM Encryption (E2EE Mode)       │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      │ HTTPS (TLS 1.3)
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           TRUST BOUNDARY: Network Edge                       │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              SERVER (Spring Boot)                            │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────────────────┐  │
│  │ Rate Limiter    │  │ File Validator  │  │ Brute Force Protection      │  │
│  └────────┬────────┘  └────────┬────────┘  └─────────────┬───────────────┘  │
│           │                    │                         │                   │
│           ▼                    ▼                         ▼                   │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                     FileStorageService                                │   │
│  │  ┌────────────────────────────────────────────────────────────────┐  │   │
│  │  │ FileEncryptionService: AES-256-GCM At-Rest Encryption          │  │   │
│  │  └────────────────────────────────────────────────────────────────┘  │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                      │                                       │
│  ┌─────────────────┐  ┌──────────────┴──────────────┐  ┌─────────────────┐  │
│  │ ClamAV Scanner  │  │ Transparency Log Service    │  │ Hash Blocklist  │  │
│  └─────────────────┘  └─────────────────────────────┘  └─────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         TRUST BOUNDARY: Storage Layer                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                    ┌─────────────────┴─────────────────┐
                    ▼                                   ▼
           ┌───────────────┐                   ┌───────────────┐
           │  PostgreSQL   │                   │  File System  │
           │   (Metadata)  │                   │  (Encrypted)  │
           └───────────────┘                   └───────────────┘
```

### Data Flow

| Step | Component | Data | Encryption State |
|------|-----------|------|------------------|
| 1 | Browser | User's file | Plaintext |
| 2 | crypto.js (E2EE mode) | File | Client-encrypted (AES-256-GCM) |
| 3 | HTTPS Transport | Ciphertext/Plaintext | TLS 1.3 |
| 4 | Server Validation | Blob | Pre-encryption validation |
| 5 | FileEncryptionService | Blob | Server-encrypted (AES-256-GCM) |
| 6 | File System | Stored file | Double-encrypted (E2EE) or Single-encrypted |

---

## Trust Boundaries

### Boundary 1: Client ↔ Network
- **Threat actors**: Network observers, MITM attackers, ISPs
- **Protection**: TLS 1.3, HSTS, Certificate Pinning (recommended)

### Boundary 2: Network ↔ Server
- **Threat actors**: External attackers, automated scanners
- **Protection**: Rate limiting, CSRF tokens, cross-site request filter, request size limits, input validation, proxy detection

### Boundary 3: Server ↔ Storage
- **Threat actors**: Server administrators, infrastructure compromise
- **Protection**: At-rest encryption, no decrypted copies on disk, deletion on expiry

### Boundary 4: E2EE Boundary (Client-only)
- **Threat actors**: Server operators, database breaches
- **Protection**: Client-side encryption with password never transmitted

### Boundary 5: Privacy tools (Client-only, except the leak tests)
- **Threat actors**: Server operators, a tampered page, STUN operator, senders of forged DNS packets
- **Protection**: Files, text and passwords are processed in the browser and never sent; scripts come from this site only (CSP). The WebRTC test contacts a STUN server run by Cloudflare, which sees the visitor's address. The DNS test uses a name server of its own that answers for one zone only

The DNS leak test is optional (`DNS_TEST_ZONE`). When it is off, no UDP port is opened.

---

## STRIDE Analysis

### S - Spoofing

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| S-01 | Attacker spoofs file owner to delete file | Delete endpoint | Medium | High | 32-character cryptographically random delete token (190 bits), constant-time comparison |
| S-02 | Attacker spoofs legitimate upload request | Upload endpoint | Low | Medium | CSRF tokens bound to the signed-in account, Fetch-Metadata / Origin check on every state-changing request, SameSite=Lax session cookie |
| S-03 | IP address spoofing for rate limit bypass | Rate limiter | Medium | Low | Client-address headers are believed only on connections from a trusted proxy (local network, Cloudflare ranges, `TRUSTED_PROXIES`); IPv6 clients are counted per /64; IP hash-based rate limiting |
| S-04 | Spoofed signed URL parameters | Signed URL endpoint | Low | High | HMAC-SHA256 over every parameter including the IP-binding and one-time flags, timestamp validation, redeemed one-time links remembered |
| S-05 | Forged DNS packets put false resolvers into a leak test | DNS leak test | Low | Low | Only names handed out for a running test are recorded, with 24 random characters, for ten minutes; the result is shown to the holder of the token only |

### T - Tampering

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| T-01 | Modify file content in transit | Network | Low | High | TLS 1.3, HTTPS-only |
| T-02 | Modify file at rest on disk | File system | Low | Critical | AES-256-GCM tag on every 64 KiB segment (AEAD); segment position and end of file are bound into the nonces, so reordering and truncation are detected; nothing is released before it is verified |
| T-03 | Tamper with transparency log | Log integrity | Low | High | Merkle tree, HMAC signatures, hash chaining |
| T-04 | Modify file metadata in database | PostgreSQL | Low | Medium | GCM tag covers file, metadata hash in transparency log |
| T-05 | Browser extension modifies crypto.js | Client-side | Medium | Critical | Subresource Integrity (SRI) recommended, CSP |

### R - Repudiation

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| R-01 | User denies uploading illegal content | Upload action | Medium | Medium | Transparency log with signed entries, hash-based content identification |
| R-02 | User denies downloading content | Download action | Medium | Low | Transparency log entries for downloads |
| R-03 | Operator denies modifying/accessing files | Admin action | Low | High | Append-only transparency log, Merkle tree proofs, public verification endpoint |

### I - Information Disclosure

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| I-01 | File content exposed via server compromise | Stored files | Low | Critical | E2EE mode: server cannot decrypt; Server-encrypted: key rotation possible |
| I-02 | Metadata leaks file information | Database | Medium | Medium | Minimal metadata storage, no readable IP addresses, hashed identifiers. Name, exact size and note are readable in every mode, also for E2EE files |
| I-03 | File IDs predictable/enumerable | Access control | Low | High | 12-character cryptographically random IDs (72+ bits entropy) |
| I-04 | Password exposed via timing attack | Authentication | Low | High | Constant-time BCrypt comparison, constant-time delete token verification |
| I-05 | Memory disclosure during decryption | Server memory | Low | High | Streaming decryption with two 64 KiB buffers per download, wiped when the download ends; no file is held in memory as a whole |
| I-06 | Temp file exposure during download | Temp directory | Low | Medium | Downloads and virus scans decrypt in memory, segment by segment; no decrypted copy is written to disk |
| I-07 | Address of the server behind Cloudflare becomes public | DNS leak test | High when enabled | Medium | Inherent: resolvers must reach the name server directly. Off by default; allow web traffic from Cloudflare only in the firewall, or leave the test off |
| I-08 | A privacy tool misses something and the user shares the file | Metadata remover, scanner | Medium | Medium | The cleaned file is read again before saving, what stays in a document is listed, and a scan without findings says that it proves nothing |

### D - Denial of Service

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| D-01 | Storage exhaustion via large uploads | File system | High | High | 2GB per-file limit, 900GB total storage limit that also counts chunked uploads still in progress, request size limits checked before a body is read, rate limit checked before an upload is received |
| D-02 | Memory exhaustion during encryption | Server memory | Medium | High | Streaming encryption in constant memory; only images and small PDFs whose metadata is stripped are held in memory (up to 25 MB each, a bounded number at a time) |
| D-03 | CPU exhaustion via many decryption requests | CPU | Medium | Medium | Rate limiting per IP, download throttling |
| D-04 | Transparency log size explosion | Database | Medium | Low | Log entry expiration, efficient Merkle tree structure |
| D-05 | ClamAV timeout/hang on crafted file | Virus scanner | None | Low | Scanner is switched off on tmp0.cc |
| D-06 | Name server abused to flood others with answers to forged senders, or flooded itself | DNS leak test | Medium | Low | Answers stay small (roughly two to three times the question), other zones are refused, answers are never answered. At most 10,000 tests with 64 addresses each are held. There is no limit per sender: limit UDP 53 in the firewall if it is abused |

### E - Elevation of Privilege

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| E-01 | Execute malicious file on server | Server | Low | Critical | No server-side execution |
| E-02 | Path traversal to access other files | File system | Low | Critical | Filename sanitization, no user-controlled paths in storage |
| E-03 | Brute force password to gain file access | Password-protected files | Medium | High | Max 5 attempts then auto-delete, BCrypt slow hashing |
| E-04 | SQL injection in metadata queries | Database | Low | Critical | JPA parameterized queries, input validation |

---

## LINDDUN Analysis

LINDDUN focuses on privacy threats. Given tmp0.cc's privacy-first design, this analysis is critical.

### L - Linkability

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| L-01 | Link multiple uploads to same user via IP | User identity | Medium | High | No IP address in the database. **Bot recognition does link** recent uploads to a keyed hash of the address, in memory only, for at most 24 hours; the team sees a pseudonym. The same kind of hash serves rate limits, abuse scores and blocks |
| L-02 | Link uploads via timing correlation | Upload patterns | Low | Low | Randomized file IDs, no account needed |
| L-03 | Link file downloads via referrer | User browsing | Low | Medium | Referrer-Policy: strict-origin-when-cross-origin |
| L-04 | Link files via unique file characteristics | File content | Medium | Medium | Not prevented: the SHA-256 of the stored file is public in the transparency log, and file size is not padded (E2EE adds exactly 48 bytes) |

### I - Identifiability

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| I-01 | Identify uploader via metadata | User identity | Low | High | No account or email needed. An optional Discord login stores a keyed hash of the ID and the username, and links uploads to that hash. File names and notes can identify and stay readable |
| I-02 | Identify via file content analysis | User identity | Medium | Medium | E2EE mode prevents server content analysis |
| I-03 | Identify via transparency log analysis | User identity | Low | Medium | Logs contain hashes, file ID, size and time, no user identifiers |
| I-04 | Identify via browser fingerprinting | User identity | Medium | Medium | No fingerprinting, no third-party analytics; own usage statistics hold no client identifier. The fingerprint test in the privacy tools reads the traits on request and shows them in the browser; they are not sent |

### N - Non-repudiation (Unwanted)

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| N-01 | User cannot deny upload when needed | Plausible deniability | Medium | Medium | E2EE files: content unknown to server; no link between file and person without a Discord login |
| N-02 | Transparency log creates permanent record | Privacy | Medium | Low | Logs contain hashes, file ID, size and time, not content or user info; entries outlive the file |

### D - Detectability

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| D-01 | Detect that a specific file exists | File existence | Medium | Low | File IDs are random, no public file listing, no search functionality |
| D-02 | Detect that user uploaded something | User activity | Low | Medium | No persistent identifiers without a Discord login; bot recognition holds hashed addresses for at most 24 hours |
| D-03 | Detect file type from encrypted blob | File metadata | Low | Low | Client-encrypted files: content opaque, but name, exact size and note are readable, and the name usually shows the type; server-encrypted: content type stored and shown to link holders |

### D - Disclosure of Information

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| D-01 | Server admin views uploaded files | File content | Medium | Critical | E2EE mode: mathematically impossible; Server-encrypted: requires key access |
| D-02 | Law enforcement data request | User/file data | Medium | High | Available: metadata, the content of files without E2EE, and for logged-in uploads the username; E2EE files cannot be decrypted; Transparency log provides audit trail |
| D-03 | Database breach exposes metadata | Metadata | Low | Medium | Minimal metadata, passwords BCrypt hashed, no IP addresses, Discord IDs only as keyed hashes (usernames readable) |

### U - Unawareness

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| U-01 | User unaware of encryption level | Trust | Medium | High | Clear UI indicators, crypto badge API, public crypto manifest |
| U-02 | User unaware of data retention | Privacy | Medium | Medium | Explicit expiration times, clear deletion confirmation |
| U-03 | User unaware of logging | Transparency | Low | Medium | Public transparency log, documentation |

### N - Non-compliance

| Threat ID | Threat | Target | Likelihood | Impact | Mitigations |
|-----------|--------|--------|------------|--------|-------------|
| N-01 | GDPR right to erasure not honored | Compliance | Low | High | Files auto-expire, manual deletion via delete token; stored objects are deleted from the bucket (an object store cannot be made to overwrite), all files are encrypted at rest |
| N-02 | Data stored beyond stated retention | Compliance | Low | Medium | Automatic expiration enforcement, scheduled cleanup tasks |

---

## Attack Surface Summary

### External Attack Surface

| Component | Entry Point | Threat Level | Notes |
|-----------|-------------|--------------|-------|
| Upload API | POST /api/upload | High | Primary attack vector, multiple validations |
| Download API | GET /d/{fileId} | Medium | Requires valid fileId |
| Delete API | DELETE /api/delete | Medium | Requires delete token |
| Signed URL API | GET /api/v1/signed/* | Low | Time-limited, signed |
| Transparency API | GET /api/v1/transparency/* | Low | Read-only, public |
| Crypto Manifest | GET /api/v1/crypto/manifest | Low | Read-only, public |
| Leak tests | GET /api/tools/address, /api/tools/dns-leak | Low | Rate limited, nothing written to the database |
| Name server | UDP 53 (optional) | Medium | Not behind Cloudflare; one zone, no recursion, off by default |

### Internal Attack Surface

| Component | Access Point | Threat Level | Notes |
|-----------|--------------|--------------|-------|
| Object Storage | S3 bucket (S3_BUCKET/S3_PREFIX) | Medium | Encrypted blobs only, key never leaves the server; ./data/uploads is transient staging |
| PostgreSQL | localhost:5432 | Low | Local only, credentials in environment |
| Encryption Keys | Environment variables | High | Must be protected at OS level |
| ClamAV Socket | localhost:3310 | None | Switched off on tmp0.cc |

---

## Mitigations Matrix

### By Threat Category

| Category | Primary Mitigations | Secondary Mitigations |
|----------|--------------------|-----------------------|
| **Spoofing** | CSRF tokens, cryptographic tokens, HMAC signatures | Constant-time comparison, nonce validation |
| **Tampering** | TLS 1.3, AES-256-GCM (AEAD), Merkle tree | Hash chaining, integrity verification |
| **Repudiation** | Transparency log, signed entries | Public verification endpoint |
| **Info Disclosure** | E2EE encryption, at-rest encryption | Secure deletion, memory limits |
| **DoS** | Rate limiting, size limits, timeouts | Streaming, semaphore limiting |
| **Privilege** | Input validation, parameterized queries | No execution |
| **Linkability** | Addresses only as keyed hashes in memory, random IDs | Accounts optional, minimal metadata |
| **Identifiability** | Accounts optional, E2EE | Hash-only logs |
| **Detectability** | Random file IDs, no listing | No search, private by default |
| **Unawareness** | Clear UI, crypto badges, manifest | Public documentation |
| **Non-compliance** | Auto-expiration, secure deletion | Delete tokens, audit logs |

### Defense in Depth Layers

```
Layer 1: Network Security
├── TLS 1.3 encryption
├── HSTS enforcement
└── Security headers (CSP, X-Frame-Options, etc.)

Layer 2: Application Security
├── CSRF protection
├── Input validation
├── Rate limiting
└── Brute force protection

Layer 3: Cryptographic Security
├── Client-side E2EE (AES-256-GCM + Argon2id)
├── Server-side at-rest encryption (AES-256-GCM)
└── HMAC signatures for URLs and logs

Layer 4: Data Security
├── Minimal data collection
├── IP addresses only as keyed hashes, in memory
├── Automatic expiration
└── Deletion from the bucket, encryption for everything

Layer 5: Transparency & Auditability
├── Append-only transparency log
├── Merkle tree proofs
├── Public verification endpoints
└── Crypto manifest disclosure
```

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial threat model |
| 1.1 | 2026-11 | S-01 to S-04, T-02, I-05, I-06, D-01, D-02, N-01 brought in line with the implementation (trusted proxies, cross-site request filter, segmented at-rest encryption, streaming downloads, secure deletion) |
| 1.2 | 2026-12 | Privacy threats brought in line with the implementation: readable metadata of E2EE files, no size padding, bot recognition, optional Discord login |
| 1.3 | 2026-12 | Privacy tools and the name server of the DNS leak test (boundary 5, S-05, I-07, I-08, D-06) |

---

## References

- [STRIDE Threat Model](https://docs.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [LINDDUN Privacy Threat Model](https://linddun.org/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [NIST SP 800-57 Key Management](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
