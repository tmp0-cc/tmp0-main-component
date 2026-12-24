# tmp0.cc Cryptographic Whitepaper

> Version 1.2 | December 2026
> Classification: Public

---

## Abstract

This whitepaper provides a comprehensive technical specification of the cryptographic systems employed by tmp0.cc, a privacy-focused temporary file sharing service. We detail the algorithms, parameters, and security guarantees of both client-side end-to-end encryption (E2EE) and server-side at-rest encryption, along with the cryptographic foundations of our transparency logging system.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Cryptographic Primitives](#2-cryptographic-primitives)
3. [Client-Side Encryption (E2EE)](#3-client-side-encryption-e2ee)
4. [Server-Side Encryption](#4-server-side-encryption)
5. [Key Management](#5-key-management)
6. [Transparency Log Cryptography](#6-transparency-log-cryptography)
7. [Signed URLs](#7-signed-urls)
8. [Security Analysis](#8-security-analysis)
9. [Compliance & Standards](#9-compliance--standards)
10. [Future Considerations](#10-future-considerations)

---

## 1. Introduction

### 1.1 Design Goals

tmp0.cc's cryptographic architecture is designed to achieve:

1. **Confidentiality**: File contents protected from unauthorized access
2. **Integrity**: Detection of any unauthorized modifications
3. **Zero-Knowledge (E2EE)**: Server mathematically cannot access E2EE file contents
4. **Auditability**: Transparent, verifiable logging of all operations
5. **Forward Secrecy**: Past files protected even if keys are compromised

### 1.2 Threat Model Summary

| Threat | Mitigation |
|--------|------------|
| Network eavesdropper | TLS 1.3 + E2EE |
| Server compromise | E2EE (client key never on server) |
| Database breach | Passwords BCrypt hashed, files AES encrypted |
| Malicious operator | E2EE mode prevents content access |
| Brute force | Argon2id (E2EE), BCrypt + auto-delete (server) |

---

## 2. Cryptographic Primitives

### 2.1 Symmetric Encryption

**Algorithm:** AES-256-GCM (Advanced Encryption Standard with Galois/Counter Mode)

| Property | Value | Rationale |
|----------|-------|-----------|
| Block cipher | AES | NIST-approved, hardware-accelerated (AES-NI) |
| Key size | 256 bits | Maximum AES key length, quantum-resistant margin |
| Mode | GCM | AEAD (authenticated encryption), single-pass |
| IV size | 96 bits (12 bytes) | GCM-recommended, maximizes efficiency |
| Tag size | 128 bits (16 bytes) | Full GCM tag, maximum integrity |

**Security Level:** 256-bit security for confidentiality, 128-bit for authentication

**GCM Counter Structure:**
```
┌────────────────────────────────────────────────────────┐
│  IV (96 bits)  │  Counter (32 bits, starts at 1)      │
└────────────────────────────────────────────────────────┘
```

### 2.2 Key Derivation

**Algorithm:** Argon2id (Memory-hard, GPU/ASIC-resistant)

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Version | Argon2id | Hybrid: resistant to both side-channel and GPU attacks |
| Time cost | 6 iterations | Balance between security and UX |
| Memory cost | 256 MB | Significantly impedes GPU/ASIC attacks |
| Parallelism | 4 threads | Utilizes multi-core CPUs |
| Output | 32 bytes (256 bits) | Direct use as AES-256 key |
| Salt | 16 bytes (128 bits) | Prevents rainbow tables, unique per file |

**Security Analysis:**
- Cost per Argon2id attempt: ~256 MB memory + 6 iterations
- GPU attack mitigation: Memory-hardness makes parallel attacks expensive
- Rainbow table prevention: Random 128-bit salt per file

### 2.3 Password Hashing (Server Mode)

**Algorithm:** BCrypt

| Parameter | Value |
|-----------|-------|
| Cost factor | 10 |
| Salt | 16 bytes (128 bits, per-password) |
| Output | 60-character string |

**Use:** Server-side password verification only (not E2EE)

### 2.4 Cryptographic Hashing

| Purpose | Algorithm | Output Size |
|---------|-----------|-------------|
| Content integrity | SHA-256 | 256 bits |
| Transparency log | SHA-256 | 256 bits |
| Blocklist matching | SHA-256 | 256 bits |
| Signed URLs | HMAC-SHA256 | 256 bits |

### 2.5 Message Authentication

**Algorithm:** HMAC-SHA256

| Use | Key Source |
|-----|------------|
| Transparency log signatures | Server signing key |
| Signed URL generation | URL signing key |

### 2.6 Key Derivation (Server)

**Algorithm:** HKDF-SHA256 (RFC 5869)

| Input | Value |
|-------|-------|
| Input keying material | Server encryption key (256 bits) |
| Salt | 32 random bytes, stored at the start of each file |
| Info | `tmp0 at-rest file key v2` |
| Output | 256-bit AES key for that one file |

---

## 3. Client-Side Encryption (E2EE)

### 3.1 Overview

End-to-end encryption ensures that file contents are encrypted in the user's browser before transmission. The server receives only ciphertext and cannot decrypt without the user's password.

### 3.2 Encryption Process

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CLIENT ENCRYPTION FLOW                           │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  1. INPUT                                                                │
│     • File: F (arbitrary bytes)                                          │
│     • Password: P (user-supplied UTF-8 string)                           │
│                                                                          │
│  2. SALT GENERATION                                                      │
│     salt ← SecureRandom(16 bytes)                                        │
│                                                                          │
│  3. KEY DERIVATION                                                       │
│     key ← Argon2id(P, salt, t=6, m=256MB, p=4, len=32)                  │
│                                                                          │
│  4. IV GENERATION                                                        │
│     iv ← SecureRandom(12 bytes)                                          │
│                                                                          │
│  5. ENCRYPTION                                                           │
│     (ciphertext, tag) ← AES-256-GCM.Encrypt(key, iv, F, AAD=∅)          │
│                                                                          │
│  6. OUTPUT FORMAT                                                        │
│     output ← version ‖ salt ‖ iv ‖ ciphertext ‖ tag                     │
│                                                                          │
│  7. CLEANUP                                                              │
│     SecureZero(key)                                                      │
│     SecureZero(P)                                                        │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3.3 Binary Format Specification

```
Offset  Size    Field           Description
──────────────────────────────────────────────────────────────────
0       4       Version         Magic bytes: 0x45324501 ("E2E" + 0x01)
4       16      Salt            Argon2id salt
20      12      IV              AES-GCM initialization vector
32      N       Ciphertext      Encrypted file content
32+N    16      Tag             GCM authentication tag
──────────────────────────────────────────────────────────────────
Total: 48 + N bytes (where N = plaintext length)
```

**Version Magic:** `0x45324501` allows future format upgrades while maintaining backward compatibility.

### 3.4 Decryption Process

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CLIENT DECRYPTION FLOW                           │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  1. INPUT                                                                │
│     • Blob: B (encrypted file from server)                               │
│     • Password: P (user-supplied UTF-8 string)                           │
│                                                                          │
│  2. PARSE HEADER                                                         │
│     version ← B[0:4]                                                     │
│     if version ≠ 0x45324501: ERROR("Unknown format")                    │
│     salt ← B[4:20]                                                       │
│     iv ← B[20:32]                                                        │
│     ciphertext ← B[32:len(B)-16]                                         │
│     tag ← B[len(B)-16:len(B)]                                            │
│                                                                          │
│  3. KEY DERIVATION                                                       │
│     key ← Argon2id(P, salt, t=6, m=256MB, p=4, len=32)                  │
│                                                                          │
│  4. DECRYPTION & VERIFICATION                                            │
│     plaintext ← AES-256-GCM.Decrypt(key, iv, ciphertext, tag, AAD=∅)    │
│     if tag_invalid: ERROR("Decryption failed - wrong password?")        │
│                                                                          │
│  5. OUTPUT                                                               │
│     return plaintext                                                     │
│                                                                          │
│  6. CLEANUP                                                              │
│     SecureZero(key)                                                      │
│     SecureZero(P)                                                        │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3.5 Security Properties

| Property | Guarantee |
|----------|-----------|
| Confidentiality | Only password holder can decrypt |
| Integrity | GCM tag detects any modification |
| Authenticity | GCM provides AEAD |
| Forward secrecy | Each file has unique salt/IV |
| Zero-knowledge | Server never receives password or key |

### 3.6 Implementation (crypto.js)

```javascript
// Key Derivation
const key = await argon2id({
    password: encoder.encode(password),
    salt: salt,
    parallelism: 4,
    iterations: 6,
    memorySize: 262144,  // 256 MB
    hashLength: 32,
    outputType: 'binary'
});

// Encryption
const cryptoKey = await crypto.subtle.importKey(
    'raw', key, { name: 'AES-GCM' }, false, ['encrypt']
);
const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv },
    cryptoKey,
    plaintext
);
```

---

## 4. Server-Side Encryption

### 4.1 At-Rest Encryption

All files stored on disk are encrypted with server-managed keys, providing protection against physical disk theft.

### 4.2 Encryption Process

Every file is sealed under a key of its own, and in segments of 64 KiB rather than as one
message. This is the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár, 2015), the
one that age and Tink use for files.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          SERVER ENCRYPTION FLOW                         │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  1. INPUT                                                               │
│     • Data: D (file bytes, possibly already E2EE encrypted)             │
│     • Key: K (256-bit server encryption key)                            │
│                                                                         │
│  2. FILE KEY                                                            │
│     salt ← SecureRandom(32 bytes)                                       │
│     Kf ← HKDF-SHA256(ikm=K, salt, info="tmp0 at-rest file key v2")      │
│                                                                         │
│  3. SEGMENTS                                                            │
│     D is cut into segments D[0..n] of 64 KiB; the last may be shorter   │
│     nonce[i] ← i as 11 bytes, big-endian ‖ (i = n ? 0x01 : 0x00)        │
│     (c[i], tag[i]) ← AES-256-GCM.Encrypt(Kf, nonce[i], D[i], AAD=∅)     │
│                                                                         │
│  4. STORAGE FORMAT                                                      │
│     file ← "tmp0enc" ‖ 0x02 ‖ salt ‖ c[0] ‖ tag[0] ‖ … ‖ c[n] ‖ tag[n]  │
│                                                                         │
│  5. WRITE TO DISK                                                       │
│     filename ← fileId + "_" + timestamp + ".enc"                        │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 4.3 Storage Format

```
Offset  Size      Field        Description
──────────────────────────────────────────────────────────────────────────
0       7         Magic        ASCII "tmp0enc"
7       1         Version      0x02
8       32        Salt         Random; with the server key it gives this file's key
40      ≤ 65552   Segment 0    Up to 64 KiB of ciphertext, then its 16-byte GCM tag
…       ≤ 65552   Segment i    Every segment except the last is exactly 65552 bytes
──────────────────────────────────────────────────────────────────────────
Total: 40 + N + 16 × max(1, ⌈N / 65536⌉) bytes for N bytes of content
```

What the layout rules out:

| Manipulation of a stored file | Why it is detected |
|-------------------------------|--------------------|
| A segment is modified | Its GCM tag no longer verifies |
| Segments are swapped or repeated | A segment only verifies at the position that is in its nonce |
| The file is cut off after a segment | The new last segment was sealed with the flag 0x00, a reader expects 0x01 |
| Data is appended | The former last segment was sealed with the flag 0x01 and with exactly its own length; a reader now sees a longer segment or expects the flag 0x00 |
| A segment from another file is inserted | Every file has a key of its own |

Because a key is used for one file only and the nonce is the segment number, no nonce can
repeat under a key. Nothing depends on random nonces not colliding.

### 4.4 Streaming

Encryption and decryption both run in one pass with constant memory (two or three 64 KiB
buffers), whatever the file size:

```java
// One segment, as the server seals it
cipher.init(ENCRYPT_MODE, fileKey, new GCMParameterSpec(128, nonce(segmentNumber, isLast)));
int sealedLength = cipher.doFinal(segment, 0, length, sealed, 0);
out.write(sealed, 0, sealedLength);
```

A download reads the stored file segment by segment. Each segment is verified before any of
its plaintext is handed on, so a client only ever receives bytes that passed their integrity
check, and no decrypted copy of a file is written to disk at any point. A file that turns out
to be damaged part-way fails at that segment: the response ends short of its announced length.

Format version 1 (until November 2026) sealed a whole file as a single GCM message under the
server key with a random IV. Decrypting such a message releases nothing before the final tag
is checked, which forced a temporary plaintext copy on disk for every larger download.
Version 2 replaced it. The server clears its storage whenever it starts, so no file had to be
converted.

### 4.5 Double Encryption (E2EE Files)

For E2EE uploads, files are encrypted twice:

```
Original File
     ↓
[Client E2EE Layer: Argon2id + AES-256-GCM]
     ↓
[Server At-Rest Layer: AES-256-GCM]
     ↓
Stored on Disk

Security: Compromise of server key still leaves E2EE layer intact
```

---

## 5. Key Management

### 5.1 Server Encryption Key

| Property | Specification |
|----------|---------------|
| Generation | SecureRandom, 256 bits |
| Storage | Environment variable (`ENCRYPTION_KEY`) |
| Format | Base64-encoded |
| Rotation | Manual, requires re-encryption |

**Key Hierarchy:**
```
Environment Variable (ENCRYPTION_KEY)
          │
          ▼
    Master Key (256 bits)
          │
          └── HKDF-SHA256 with a random 256-bit salt per file
                    │
                    ▼
              File Key (256 bits, used for one file only)
```

The master key encrypts nothing itself. Signed URLs, the transparency log and the
hashing of client addresses and Discord IDs each have a key of their own
(`SIGNED_URL_SECRET`, `TRANSPARENCY_SIGNING_KEY`,
`RATE_LIMITER_HMAC_SECRET`, `DISCORD_HMAC_SECRET`).

### 5.2 Ephemeral Key Mode

For deployments without persistent key storage:

```java
if (configuredKey == null) {
    // Generate ephemeral key on startup
    key = new byte[32];
    SecureRandom.getInstanceStrong().nextBytes(key);
    log.warn("Using ephemeral encryption key - files will be inaccessible after restart");
}
```

**Use case:** Truly temporary files that should not survive server restart.

### 5.3 Client Key Derivation

E2EE keys are derived client-side and never transmitted:

```
User Password
     ↓
Argon2id(password, salt, params)
     ↓
256-bit AES Key (exists only in browser memory)
     ↓
After encryption: SecureZero(key)
```

---

## 6. Transparency Log Cryptography

### 6.1 Overview

The transparency log provides append-only, tamper-evident logging based on Certificate Transparency (RFC 6962) principles.

### 6.2 Hash Chain

Each log entry includes a hash linking to the previous entry:

```
Entry[n].previousHash = Entry[n-1].entryHash
Entry[n].entryHash = SHA256(logId ‖ timestamp ‖ contentHash ‖ metadataHash ‖ previousHash)
```

**Chain Verification:**
```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ Entry 1 │───▶│ Entry 2 │───▶│ Entry 3 │───▶│ Entry 4 │
│ prev=∅  │    │prev=H(1)│    │prev=H(2)│    │prev=H(3)│
│ hash=H1 │    │ hash=H2 │    │ hash=H3 │    │ hash=H4 │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
```

### 6.3 Merkle Tree

Entries are organized into a Merkle tree for efficient inclusion proofs:

```
                    Root Hash
                   /         \
              H(AB)           H(CD)
             /    \          /    \
          H(A)   H(B)     H(C)   H(D)
           |      |        |      |
        Entry1 Entry2  Entry3 Entry4
```

**Inclusion Proof:** To prove Entry2 is in the log:
```
Proof = [H(A), H(CD)]
Verification: Root == H(H(H(A) + H(Entry2)) + H(CD))
```

### 6.4 Entry Signature

Each entry is signed with HMAC-SHA256:

```
signature = HMAC-SHA256(signingKey, entryHash)
```

### 6.5 Signed Tree Head (STH)

The current log state is published as a Signed Tree Head:

```json
{
  "treeSize": 1000,
  "timestamp": "2026-02-02T10:00:00Z",
  "sha256RootHash": "a3f2...",
  "signature": "b4e1..."
}
```

### 6.6 Privacy Preservation

Logs contain only cryptographic hashes:

| Field | Content | Privacy |
|-------|---------|---------|
| contentHash | SHA256(encrypted file) | Cannot derive content |
| metadataHash | SHA256(fileId:op:time:size:e2ee) | No PII |
| entryHash | SHA256(log fields) | No PII |

---

## 7. Signed URLs

### 7.1 Purpose

Signed URLs provide time-limited, tamper-proof download authorization.

### 7.2 Signature Generation

```
data = "tmp0-signed-url-v2" ‖ LF ‖ fileId ‖ LF ‖ expiration ‖ LF ‖ nonce ‖ LF ‖ client ‖ LF ‖ oneTime
signature = Base64Url(HMAC-SHA256(signingKey, data))
```

`client` is the address the link is bound to (for IPv6 its /64 network) or empty, `oneTime`
is `1` or `0`. Each value stands on a line of its own and is checked for its shape before
anything is signed or verified (file ID: 12 alphanumeric characters, nonce: 16 random bytes
as 22 Base64Url characters), so no value can be made to read as part of another.

### 7.3 URL Format

```
/api/v1/signed/download/{fileId}?sig={signature}&exp={expiration}&nonce={nonce}[&ipb=1][&otu=1]
```

`ipb=1` marks a link bound to a client address, `otu=1` a one-time link. Both flags are
covered by the signature: leaving one out makes the link invalid, not unrestricted.

### 7.4 Security Features

| Feature | Implementation |
|---------|----------------|
| Time-limited | Expiration timestamp in signature data, 1 second to 7 days |
| Tamper-proof | HMAC prevents modification |
| Replay protection | Optional one-time use: the nonce of a redeemed link is remembered until the link expires |
| IP binding | Optional client address in signature |
| Download limits | A signed download counts against the file's download limit and burn-after-reading like any other |
| Constant-time verification | Prevents timing attacks |

---

## 8. Security Analysis

### 8.1 Cryptographic Strength

| Component | Security Level | Notes |
|-----------|---------------|-------|
| AES-256 | 256 bits | Quantum-resistant (Grover's: 128-bit effective) |
| GCM mode | 128 bits | Per NIST recommendations |
| Argon2id | Memory-hard | Resistant to GPU/ASIC attacks |
| SHA-256 | 256 bits | Collision-resistant |
| HMAC-SHA256 | 256 bits | PRF security |

### 8.2 Attack Resistance

**Brute Force (E2EE):**
```
Cost per attempt: 256 MB memory × 6 iterations
At 10,000 attempts/second (optimistic):
  - 8-character password (94^8): ~17 million years
  - 12-character password (94^12): ~10^18 years
```

**Brute Force (Server Password):**
```
BCrypt cost factor 10: ~100ms per attempt
Auto-delete after 5 failures: Maximum 5 attempts
```

**Side-Channel Resistance:**
- Constant-time comparison for tokens and passwords
- No timing information leakage in authentication

### 8.3 Known Limitations

1. **GCM IV Reuse:** Using same IV with same key breaks security. At rest this cannot happen: every file has its own key and the nonce is the segment number. E2EE: the key comes from a fresh random salt for every file, and the IV is random as well.

2. **GCM with Large Data:** A single GCM message is limited to about 64 GiB. At rest a message is one 64 KiB segment. E2EE seals a file as one message, and the 2 GB file size limit keeps it far below that bound.

3. **Argon2id Memory:** Low-memory devices may struggle with 256 MB requirement.

4. **Quantum Computing:** AES-256 provides post-quantum margin; GCM authentication does not.

---

## 9. Compliance & Standards

### 9.1 Standards Compliance

| Standard | Compliance |
|----------|------------|
| NIST SP 800-38D | GCM mode implementation |
| NIST SP 800-132 | Password-based key derivation |
| RFC 4106 | AES-GCM in IPsec (implementation reference) |
| RFC 6962 | Certificate Transparency (log design) |
| OWASP | Cryptographic guidelines |

### 9.2 Algorithm Provenance

| Algorithm | Specification | Implementation |
|-----------|---------------|----------------|
| AES-256-GCM | FIPS 197 + SP 800-38D | Java Cryptography Architecture |
| Argon2id | RFC 9106 | argon2-browser (WebAssembly) |
| SHA-256 | FIPS 180-4 | WebCrypto API / Java |
| HMAC-SHA256 | RFC 2104 | Java Cryptography Architecture |
| HKDF-SHA256 | RFC 5869 | Java Cryptography Architecture (`javax.crypto.KDF`, Java 25) |
| BCrypt | Provos & Mazières, 1999 | Spring Security |

---

## 10. Future Considerations

### 10.1 Potential Enhancements

1. **Post-Quantum Cryptography:** Evaluation of CRYSTALS-Kyber for key encapsulation
2. **Key Rotation:** Automated server key rotation with re-encryption
3. **Hardware Security Modules:** HSM integration for key storage
4. **Threshold Encryption:** Multi-party key recovery for enterprise use

### 10.2 Deprecation Policy

- Algorithm changes will be announced 6 months in advance
- Old formats will be supported for 12 months after deprecation
- Version field in E2EE format enables graceful migration

This policy is about formats that leave the server and that others depend on: the E2EE file
format above all. The at-rest format (section 4) never leaves the server, and no stored file
outlives a restart, so it can change with a release; so can the format of signed URLs, which
are valid for a week at most and point at files that a restart removes.

---

## Appendix A: Reference Implementation

### A.1 E2EE Encryption (JavaScript)

```javascript
async function encryptFile(file, password) {
    const VERSION = new Uint8Array([0x45, 0x32, 0x45, 0x01]);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    // Key derivation
    const key = await argon2id({
        password: new TextEncoder().encode(password),
        salt: salt,
        parallelism: 4,
        iterations: 6,
        memorySize: 262144,
        hashLength: 32,
        outputType: 'binary'
    });

    // Import key for WebCrypto
    const cryptoKey = await crypto.subtle.importKey(
        'raw', key, { name: 'AES-GCM' }, false, ['encrypt']
    );

    // Encrypt
    const plaintext = await file.arrayBuffer();
    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        cryptoKey,
        plaintext
    );

    // Assemble output
    const output = new Uint8Array(4 + 16 + 12 + ciphertext.byteLength);
    output.set(VERSION, 0);
    output.set(salt, 4);
    output.set(iv, 20);
    output.set(new Uint8Array(ciphertext), 32);

    return new Blob([output]);
}
```

### A.2 Server Encryption (Java)

```java
static final int SEGMENT = 64 * 1024;
static final byte[] MAGIC = {'t', 'm', 'p', '0', 'e', 'n', 'c', 2};

public void encrypt(InputStream in, OutputStream out, SecretKey masterKey) throws Exception {
    byte[] salt = new byte[32];
    new SecureRandom().nextBytes(salt);
    SecretKey fileKey = KDF.getInstance("HKDF-SHA256").deriveKey("AES",
            HKDFParameterSpec.ofExtract().addIKM(masterKey).addSalt(salt)
                    .thenExpand("tmp0 at-rest file key v2".getBytes(US_ASCII), 32));

    out.write(MAGIC);
    out.write(salt);

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    byte[] current = in.readNBytes(SEGMENT);
    for (long number = 0; ; number++) {
        // A segment can only be sealed once it is known whether another one follows
        byte[] next = current.length == SEGMENT ? in.readNBytes(SEGMENT) : new byte[0];
        boolean last = next.length == 0;

        cipher.init(Cipher.ENCRYPT_MODE, fileKey, new GCMParameterSpec(128, nonce(number, last)));
        out.write(cipher.doFinal(current));
        if (last) {
            return;
        }
        current = next;
    }
}

// Segment number in the first eleven bytes, big-endian; 1 in the twelfth for the last segment
static byte[] nonce(long number, boolean last) {
    byte[] nonce = new byte[12];
    for (int i = 0; i < Long.BYTES; i++) {
        nonce[10 - i] = (byte) (number >>> (8 * i));
    }
    nonce[11] = (byte) (last ? 1 : 0);
    return nonce;
}
```

---

## Appendix B: Glossary

| Term | Definition |
|------|------------|
| AEAD | Authenticated Encryption with Associated Data |
| E2EE | End-to-End Encryption |
| GCM | Galois/Counter Mode |
| HMAC | Hash-based Message Authentication Code |
| IV | Initialization Vector |
| KDF | Key Derivation Function |
| Merkle Tree | Binary hash tree for efficient proofs |
| Nonce | Number used once |
| Salt | Random data to prevent precomputation attacks |
| STH | Signed Tree Head |

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial cryptographic whitepaper |
| 1.1 | 2026-11 | At-rest format 2: 64 KiB AES-256-GCM segments under a per-file HKDF key (4.2 to 4.4, 5.1, A.2); signed URL format 2 (7.2 to 7.4) |
| 1.2 | 2026-12 | Corrected the E2EE version bytes (0x45324501) and overhead (48 bytes) (3.3, 3.4, A.1); the format itself is unchanged |

---

## Contact

For security inquiries or vulnerability reports, please contact the security team through responsible disclosure channels.
