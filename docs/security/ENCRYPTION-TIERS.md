# tmp0.cc Encryption Tiers

> Version 1.0 | February 2026
> Classification: Public

This document provides a clear separation and technical explanation of the three encryption modes available on tmp0.cc.

---

## Overview

tmp0.cc offers three distinct encryption tiers, each providing different security guarantees:

| Tier | Name | Server Access | Use Case |
|------|------|---------------|----------|
| **Tier 1** | Plain Upload (At-Rest Encrypted) | Full | Non-sensitive files, maximum compatibility |
| **Tier 2** | Server-Encrypted (Password Protected) | Full (with password) | Sensitive files requiring server-side password gate |
| **Tier 3** | True E2EE (End-to-End Encrypted) | None | Maximum privacy, zero-knowledge |

---

## Tier 1: Plain Upload (At-Rest Encryption)

### Description

Files uploaded without client-side encryption. The server encrypts files at rest using AES-256-GCM, each file under a key of its own that is derived from the deployment-wide key.

### Data Flow

```
┌──────────┐     HTTPS/TLS 1.3     ┌──────────────────────────────────┐
│  Browser │ ──────────────────────▶ │         tmp0.cc Server           │
│          │   Plaintext file       │                                  │
└──────────┘                        │  1. Receive plaintext            │
                                    │  2. Validate content             │
                                    │  3. Check hash blocklist         │
                                    │  4. Encrypt with server key      │
                                    │  5. Store encrypted              │
                                    └──────────────────────────────────┘
                                                    │
                                                    ▼
                                    ┌──────────────────────────────────┐
                                    │         File System              │
                                    │  [AES-256-GCM encrypted blob]    │
                                    └──────────────────────────────────┘
```

### Technical Details

| Property | Value |
|----------|-------|
| Transport Encryption | TLS 1.3 |
| At-Rest Encryption | AES-256-GCM |
| Key Source | Server environment variable (`ENCRYPTION_KEY`) |
| File Key | HKDF-SHA256 of the server key and a random 32-byte salt per file |
| Segments | 64 KiB each, sealed separately |
| Nonce | 12 bytes: segment number and a last-segment flag |
| Authentication | GCM tag (128-bit) on every segment |
| Server Access | Full content access |
| Virus Scanning | ❌ Not active |
| Hash Blocklist | ✅ Enabled |

### Encrypted File Format

```
"tmp0enc" 0x02 (8B) | Salt (32B) | Segment 0 | Segment 1 | ... | last Segment

Segment = up to 64 KiB of encrypted content + GCM tag (16B)
```

Details in the [Cryptographic Whitepaper](CRYPTO-WHITEPAPER.md), section 4.

### Security Properties

✅ **Protected against:**
- Disk theft (at-rest encryption)
- Database breach (content not in DB)
- Network eavesdropping (TLS)

⚠️ **NOT protected against:**
- Server compromise (server has decryption key)
- Malicious server operator
- Legal data requests (server can decrypt)

### When to Use

- Non-sensitive files
- Maximum download speed needed
- Recipient may not support JavaScript/WebCrypto

---

## Tier 2: Server-Encrypted (Password Protected)

### Description

Files uploaded without client-side encryption, but protected by a server-verified password. Server encrypts at rest and requires password for download.

### Data Flow

```
┌──────────┐     HTTPS/TLS 1.3     ┌──────────────────────────────────┐
│  Browser │ ──────────────────────▶ │         tmp0.cc Server           │
│          │   File + Password      │                                  │
└──────────┘                        │  1. Receive plaintext            │
                                    │  2. BCrypt hash password         │
                                    │  3. Store password hash          │
                                    │  4. Validate content             │
                                    │  5. Encrypt with server key      │
                                    │  6. Store encrypted              │
                                    └──────────────────────────────────┘
                                                    │
                                           ┌────────┴────────┐
                                           ▼                 ▼
                                    ┌────────────┐   ┌───────────────┐
                                    │  Database  │   │  File System  │
                                    │ (BCrypt    │   │ (AES-256-GCM  │
                                    │  hash)     │   │  encrypted)   │
                                    └────────────┘   └───────────────┘
```

### Download Flow

```
┌──────────┐                        ┌──────────────────────────────────┐
│  Browser │ ──────────────────────▶ │         tmp0.cc Server           │
│          │   Password attempt     │                                  │
└──────────┘                        │  1. BCrypt verify password       │
     ▲                              │  2. If valid: decrypt file       │
     │                              │  3. Stream to browser            │
     │                              │  4. Log to transparency log      │
     │                              └──────────────────────────────────┘
     │                                              │
     └──────────────────────────────────────────────┘
              Decrypted file (over TLS)
```

### Technical Details

| Property | Value |
|----------|-------|
| Transport Encryption | TLS 1.3 |
| At-Rest Encryption | AES-256-GCM |
| Password Storage | BCrypt (cost factor 10) |
| Password Verification | Server-side |
| Brute Force Protection | Max 5 attempts → file auto-deleted |
| Server Access | Full content access (with password) |
| Virus Scanning | ❌ Not active |
| Hash Blocklist | ✅ Enabled |

### Brute Force Protection

```
Failed Attempt → Counter++ → If counter >= 5:
                                  │
                                  ▼
                            ┌─────────────────┐
                            │ AUTO-DELETE     │
                            │ File removed    │
                            │ permanently     │
                            └─────────────────┘
```

### Security Properties

✅ **Protected against:**
- Disk theft (at-rest encryption)
- Unauthorized access (password required)
- Brute force attacks (auto-deletion)
- Network eavesdropping (TLS)

⚠️ **NOT protected against:**
- Server compromise (server can decrypt with knowledge of password hash)
- Malicious server operator
- Legal data requests with password

### When to Use

- Sensitive files requiring access control
- When recipient cannot use E2EE (no JS/WebCrypto)
- Shared password via separate channel

---

## Tier 3: True E2EE (End-to-End Encrypted)

### Description

Files encrypted **in the browser** before upload. The server never sees the plaintext or the password. This provides true zero-knowledge encryption.

### Data Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                          Browser (crypto.js)                         │
│                                                                      │
│  1. User enters password                                             │
│  2. Argon2id: password + salt → 256-bit key                         │
│  3. AES-256-GCM: key + IV → encrypt file                            │
│  4. Package: [version][salt][IV][ciphertext+tag]                    │
│                                                                      │
│  Password NEVER leaves the browser                                   │
└─────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ HTTPS/TLS 1.3
                                    │ Only ciphertext transmitted
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                          tmp0.cc Server                              │
│                                                                      │
│  1. Receive opaque ciphertext blob                                   │
│  2. CANNOT decrypt (no key)                                          │
│  3. CANNOT scan contents (blob only, as received)                    │
│  4. Hash for blocklist (of ciphertext, not content)                 │
│  5. Encrypt again with server key (defense in depth)                │
│  6. Store double-encrypted                                           │
│  7. Mark as clientEncrypted: true                                    │
└─────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
                    ┌───────────────────────────────────┐
                    │           File System             │
                    │                                   │
                    │  [Server Encryption Layer]        │
                    │     └─[Client E2EE Layer]         │
                    │          └─[Original File]        │
                    │                                   │
                    └───────────────────────────────────┘
```

### Download Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                          tmp0.cc Server                              │
│                                                                      │
│  1. Decrypt server encryption layer                                  │
│  2. Stream client-encrypted blob to browser                          │
│  3. Server STILL cannot read content                                 │
└─────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ HTTPS/TLS 1.3
                                    │ Client-encrypted blob
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                          Browser (crypto.js)                         │
│                                                                      │
│  1. Parse: [version][salt][IV][ciphertext+tag]                      │
│  2. Argon2id: password + salt → 256-bit key                         │
│  3. AES-256-GCM: key + IV → decrypt file                            │
│  4. Verify GCM tag (integrity)                                       │
│  5. Present decrypted file to user                                   │
│                                                                      │
│  Decryption happens ENTIRELY in browser                              │
└─────────────────────────────────────────────────────────────────────┘
```

### Technical Details

| Property | Value |
|----------|-------|
| Client Algorithm | AES-256-GCM |
| Key Derivation | Argon2id |
| Argon2id Time Cost | 6 iterations |
| Argon2id Memory Cost | 256 MB |
| Argon2id Parallelism | 4 threads |
| Salt Length | 16 bytes (128 bits) |
| IV Length | 12 bytes (96 bits) |
| Key Length | 32 bytes (256 bits) |
| GCM Tag | 128 bits |
| Server Knowledge | Content: none. File name, exact size and note are readable |
| Size Overhead | 48 bytes, no padding |
| Virus Scanning | ❌ Not active |
| Hash Blocklist | ⚠️ Ciphertext hash only |

### E2EE Blob Format

```
┌──────────────┬──────────────┬─────────────┬──────────────────────────┐
│ Version (4B) │  Salt (16B)  │   IV (12B)  │ Ciphertext + GCM Tag     │
│  0x45324501  │              │             │         (16B tag)        │
│  "E2E\x01"   │              │             │                          │
└──────────────┴──────────────┴─────────────┴──────────────────────────┘
```

### Key Derivation (Argon2id)

```
Password (user input)
     │
     ▼
┌─────────────────────────────────────────────┐
│              Argon2id KDF                    │
│                                             │
│  Salt: 16 random bytes                       │
│  Time: 6 iterations                          │
│  Memory: 256 MB (GPU-resistant)             │
│  Parallelism: 4 threads                      │
│  Output: 32 bytes (256 bits)                │
└─────────────────────────────────────────────┘
     │
     ▼
256-bit AES Key
```

### Security Properties

✅ **Protected against:**
- Server compromise (server cannot decrypt)
- Malicious server operator (no key access)
- Legal data requests (mathematically impossible to comply)
- Network eavesdropping (encrypted before TLS)
- Database breach (no keys stored)
- Memory dumps (Argon2id parameters require significant computation)

⚠️ **Limitations:**
- File name, exact size and note stay readable for the server
- Contents cannot be scanned for viruses
- Weak passwords reduce security
- Browser must support WebCrypto API
- Password loss = data loss (no recovery)

❌ **NOT protected against:**
- Compromised browser/device
- Keyloggers capturing password
- Weak password attacks (mitigated by Argon2id)
- Quantum computing (future concern)

### When to Use

- Maximum privacy required
- Zero-trust server model
- Sensitive personal/business data
- When you cannot or don't want to trust the server
- Whistleblower scenarios
- Medical/legal documents

---

## Comparison Table

| Feature | Tier 1: Plain | Tier 2: Server-Encrypted | Tier 3: E2EE |
|---------|---------------|--------------------------|--------------|
| **Client-side encryption** | ❌ No | ❌ No | ✅ Yes |
| **At-rest encryption** | ✅ Yes | ✅ Yes | ✅ Yes (double) |
| **Password protected** | ❌ No | ✅ Yes (server) | ✅ Yes (client) |
| **Server can read** | ✅ Yes | ✅ Yes | ❌ No |
| **Virus scanning** | ❌ No | ❌ No | ❌ No |
| **Hash blocklist** | ✅ Content | ✅ Content | ⚠️ Ciphertext |
| **Legal compliance** | ✅ Full | ✅ Full | ❌ Cannot decrypt |
| **Password recovery** | N/A | ❌ No | ❌ No |
| **Requires JavaScript** | ❌ No | ❌ No | ✅ Yes |
| **WebCrypto required** | ❌ No | ❌ No | ✅ Yes |
| **Max file size** | 2 GB | 2 GB | Browser-limited |
| **Speed** | Fastest | Fast | Slower (client crypto) |

---

## Trust Model Comparison

### Who Must Be Trusted?

| Party | Tier 1 | Tier 2 | Tier 3 |
|-------|--------|--------|--------|
| tmp0.cc Server | ✅ Full trust | ✅ Full trust | ❌ Zero trust |
| tmp0.cc Operators | ✅ Must trust | ✅ Must trust | ❌ Zero trust |
| Network (TLS) | ✅ Must trust | ✅ Must trust | ⚠️ Metadata only |
| Your Browser | ✅ Must trust | ✅ Must trust | ✅ Must trust |
| Your Device | ✅ Must trust | ✅ Must trust | ✅ Must trust |
| crypto.js Code | N/A | N/A | ✅ Must trust |

### Threat Actor Capabilities

| Threat Actor | Tier 1 | Tier 2 | Tier 3 |
|--------------|--------|--------|--------|
| Network observer | ❌ TLS protected | ❌ TLS protected | ❌ Pre-encrypted |
| Server breach | ⚠️ With key | ⚠️ With key + password | ❌ Cannot decrypt |
| DB breach | ✅ No content | ⚠️ Password hash | ❌ Cannot decrypt |
| Rogue employee | ⚠️ With access | ⚠️ With access | ❌ Cannot decrypt |
| Law enforcement | ✅ Can obtain | ✅ Can obtain | ❌ Cannot obtain |
| File system access | ⚠️ With key | ⚠️ With key | ❌ Cannot decrypt |

---

## Implementation Indicators

### How to Identify Encryption Tier

**In Database (UploadedFile entity):**
```java
clientEncrypted = false, passwordHash = null    → Tier 1 (Plain)
clientEncrypted = false, passwordHash != null   → Tier 2 (Server-Encrypted)
clientEncrypted = true                          → Tier 3 (E2EE)
```

**In Crypto Badge API:**
```json
{
  "encryptionType": "none",           // Tier 1
  "encryptionType": "server-side",    // Tier 2
  "encryptionType": "e2ee"            // Tier 3
}
```

**In File Header (Tier 3 only):**
```
First 4 bytes: 0x45 0x32 0x45 0x01 ("E2E\x01") → Confirmed E2EE
```

---

## Choosing the Right Tier

```
                    ┌─────────────────────────────┐
                    │ Do you need maximum privacy │
                    │ (zero-trust server)?        │
                    └─────────────┬───────────────┘
                                  │
                    ┌─────────────┴─────────────┐
                    │                           │
                   Yes                          No
                    │                           │
                    ▼                           ▼
            ┌───────────────┐     ┌─────────────────────────┐
            │   Tier 3:     │     │ Do you need password    │
            │   True E2EE   │     │ protection?             │
            └───────────────┘     └─────────────┬───────────┘
                                                │
                                  ┌─────────────┴─────────────┐
                                  │                           │
                                 Yes                          No
                                  │                           │
                                  ▼                           ▼
                          ┌───────────────┐         ┌───────────────┐
                          │   Tier 2:     │         │   Tier 1:     │
                          │   Server-     │         │   Plain       │
                          │   Encrypted   │         │   Upload      │
                          └───────────────┘         └───────────────┘
```

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial encryption tiers documentation |
