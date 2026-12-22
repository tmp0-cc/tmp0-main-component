# tmp0.cc Visibility Matrix

> Version 1.0 | February 2026
> Classification: Public

This document provides complete transparency about what data tmp0.cc can and cannot access across different encryption modes.

---

## Quick Reference

| Data Type | Plain Upload | Server-Encrypted | True E2EE |
|-----------|:------------:|:----------------:|:---------:|
| File content | ✅ Can see | ⚠️ Can decrypt | ❌ Cannot see |
| File name | ✅ Can see | ✅ Can see | ✅ Can see |
| File size | ✅ Can see | ✅ Can see | ⚠️ Padded size |
| File type (MIME) | ✅ Can see | ✅ Can see | ❌ Cannot see |
| Password | N/A | ✅ Hash stored | ❌ Never sent |
| IP address | ❌ Not stored | ❌ Not stored | ❌ Not stored |
| User identity | ❌ Not collected | ❌ Not collected | ❌ Not collected |

**Legend:**
- ✅ Can see/access
- ⚠️ Technically possible but limited
- ❌ Cannot see/access
- N/A Not applicable

---

## Detailed Visibility Matrix

### 1. File Content

| Mode | Server Access | Database | Disk Storage | Notes |
|------|---------------|----------|--------------|-------|
| **Plain Upload** | Full access during processing | Not stored | Encrypted at rest | Content visible during validation/scanning |
| **Server-Encrypted** | Full access with encryption key | Not stored | Encrypted at rest | Can decrypt if key available |
| **True E2EE** | Never accessible | Not stored | Double-encrypted | Client encrypts before upload; server sees only ciphertext |

#### What This Means

**Plain Upload:**
```
User File → [TLS] → Server processes → Encrypt → Store
                         ↑
                    Server CAN read
```

**Server-Encrypted:**
```
User File → [TLS] → Server encrypts with server key → Store
                         ↑
              Server CAN decrypt (has key)
```

**True E2EE:**
```
User File → [Argon2id+AES-256-GCM] → [TLS] → Server stores → Store
                    ↑                            ↑
           User's password                 Server CANNOT read
          (never sent to server)           (no key access)
```

---

### 2. Metadata Visibility

| Data Point | Stored | Accessible To | Retention | Purpose |
|------------|--------|---------------|-----------|---------|
| File ID | ✅ Yes | Public (link holder) | Until expiry | File identification |
| Original filename | ✅ Yes | Server + link holder | Until expiry | Download filename |
| File size | ✅ Yes | Server + link holder | Until expiry | Storage management |
| Content type | ✅ Yes | Server + link holder | Until expiry | Browser handling |
| Upload timestamp | ✅ Yes | Server only | Until expiry | Expiration calculation |
| Expiry timestamp | ✅ Yes | Server + link holder | Until expiry | User information |
| Download count | ✅ Yes | Server + link holder | Until expiry | Statistics |
| Delete token | ✅ Yes | Uploader only | Until expiry | Deletion authorization |

---

### 3. User Information

| Data Point | Collected | Stored | Notes |
|------------|-----------|--------|-------|
| IP Address | ✅ Processed | ❌ Never stored | Only hashed temporarily for rate limiting |
| Email | ❌ Never | N/A | No account system |
| Name | ❌ Never | N/A | No account system |
| Browser fingerprint | ❌ Never | N/A | No fingerprinting |
| Cookies (tracking) | ❌ Never | N/A | No tracking cookies |
| User agent | ⚠️ In logs | ⚠️ Temporary | Standard web server logging, rotated |

#### IP Address Handling

```
Request IP → SHA-256 Hash → Rate Limit Check → Hash Discarded
                               ↓
                    In-memory cache only
                    (not written to database)
```

**We explicitly do NOT:**
- Store raw IP addresses
- Link IPs to file uploads
- Create user profiles
- Track users across sessions

---

### 4. Cryptographic Material

| Material | Mode | Server Access | Storage |
|----------|------|---------------|---------|
| **E2EE Password** | E2EE | ❌ Never received | N/A |
| **E2EE Derived Key** | E2EE | ❌ Never computed | N/A |
| **Server Password** | Server-Encrypted | ✅ Hash only | BCrypt hash |
| **Server Encryption Key** | All modes | ✅ Has access | Environment variable |
| **File encryption IV** | All modes | ✅ Part of blob | Stored with file |
| **Argon2id salt** | E2EE | ⚠️ In ciphertext | Part of encrypted blob |

---

### 5. Transparency Log Visibility

| Log Entry Field | Visibility | Contains |
|-----------------|------------|----------|
| Log ID | Public | Random UUID |
| Operation type | Public | UPLOAD/DOWNLOAD/DELETE |
| Timestamp | Public | Event time |
| Content hash | Public | SHA-256 of encrypted blob |
| Metadata hash | Public | SHA-256 of metadata fields |
| Entry hash | Public | Chain verification hash |
| Previous hash | Public | Link to previous entry |
| Signature | Public | HMAC-SHA256 of entry |
| Merkle root | Public | Tree root hash |

**What logs do NOT contain:**
- ❌ File content
- ❌ File names
- ❌ IP addresses
- ❌ User identifiers
- ❌ Passwords or keys
- ❌ Geographic information

---

## Encryption Mode Comparison

### Server Capabilities by Mode

| Capability | Plain | Server-Encrypted | E2EE |
|------------|-------|------------------|------|
| Read file content | ✅ Yes | ⚠️ With key | ❌ No |
| Scan for viruses | ⚠️ Possible, switched off* | ⚠️ Possible, switched off* | ❌ No |
| Check hash blocklist | ✅ Yes | ✅ Yes | ⚠️ Encrypted hash only |
| Detect file type | ✅ Yes | ✅ Yes | ❌ No |
| Compress file | ✅ Yes | ✅ Yes | ❌ No |
| Respond to legal requests | ✅ Full content | ⚠️ With key | ❌ Cannot provide |
| Recover from lost password | N/A | ❌ No** | ❌ No |

*tmp0.cc runs no malware scan. Every file is marked as `scanStatus: SKIPPED`.
**Password hash enables verification, not recovery

### Trust Model by Mode

| Trust Requirement | Plain | Server-Encrypted | E2EE |
|-------------------|-------|------------------|------|
| Trust server with content | ✅ Required | ✅ Required | ❌ Not required |
| Trust server with metadata | ✅ Required | ✅ Required | ⚠️ Limited metadata |
| Trust TLS implementation | ✅ Required | ✅ Required | ⚠️ For metadata only |
| Trust client crypto | N/A | N/A | ✅ Required |
| Trust server crypto | ✅ At-rest only | ✅ Full | ✅ At-rest layer only |

---

## What We Cannot Do (by design)

### Even with Full Database & File System Access

1. **Read E2EE file contents** — No key material available
2. **Identify who uploaded what** — No user identifiers stored
3. **Link uploads to IP addresses** — IPs only hashed for rate limiting, then discarded
4. **Recover E2EE passwords** — Password never transmitted to server
5. **Provide decrypted E2EE files to law enforcement** — Mathematically impossible
6. **Track users across sessions** — No persistent identifiers
7. **See E2EE file types** — MIME type inside encrypted envelope
8. **Modify files undetected** — GCM authentication tags + transparency log

### With Root Server Access

| Action | Plain | Server-Encrypted | E2EE |
|--------|-------|------------------|------|
| Read current files | ✅ Possible | ⚠️ Need env key | ❌ Impossible |
| Read historical files | ❌ Deleted | ❌ Deleted | ❌ Impossible |
| Intercept new uploads | ✅ Possible | ✅ Possible | ❌ Pre-encrypted |
| Identify uploaders | ❌ No data | ❌ No data | ❌ No data |
| Forge transparency log | ⚠️ Detectable | ⚠️ Detectable | ⚠️ Detectable |

---

## Operator Transparency Commitment

### Data We Collect
- File content (encrypted at rest)
- File metadata (name, size, type, timestamps)
- Cryptographic hashes (for blocklist, transparency)
- BCrypt password hashes (server-encrypted mode only)

### Data We Explicitly Do NOT Collect
- IP addresses (beyond temporary rate limiting)
- Email addresses
- Account credentials
- Browser fingerprints
- Tracking cookies
- Geographic location
- Referrer URLs
- User behavior patterns

### Data We Cannot Access (E2EE mode)
- File content
- File type
- Original file structure
- Password or derived key

---

## Verification

### How to Verify These Claims

1. **Transparency Log**: Query `/api/v1/transparency/entries` to see log structure
2. **Crypto Manifest**: Check `/api/v1/crypto/manifest` for algorithm details
3. **Signed Tree Head**: Verify at `/api/v1/transparency/sth`
4. **Source Code**: Review FileEncryptionService.java and crypto.js
5. **Network Inspection**: Use browser dev tools to confirm password never sent (E2EE mode)

### Crypto Badge API

For any file, retrieve its security status:
```
GET /api/v1/crypto/badge/{fileId}
```

Returns:
- Encryption type (E2EE vs Server-side)
- Integrity information
- Security features active
- Badge signature for verification

---

## Summary Table

| Question | Answer |
|----------|--------|
| Can tmp0.cc read my E2EE files? | **No** — Password never leaves your browser |
| Does tmp0.cc store my IP? | **No** — Only temporary hash for rate limiting |
| Can tmp0.cc identify me? | **No** — No accounts, no PII collected |
| Can tmp0.cc comply with data requests? | **Limited** — E2EE files cannot be decrypted |
| Can files be modified without detection? | **No** — GCM tags + Merkle tree prevent tampering |
| Can I verify tmp0.cc's claims? | **Yes** — Public transparency log + crypto manifest |

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial visibility matrix |
