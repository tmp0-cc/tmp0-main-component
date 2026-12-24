# tmp0.cc Visibility Matrix

> Version 1.2 | December 2026
> Classification: Public

This document provides complete transparency about what data tmp0.cc can and cannot access across different encryption modes. It is about files; pastes are stored as sent, unless the command line tool encrypted them.

---

## Quick Reference

| Data Type | Plain Upload | Server-Encrypted | True E2EE |
|-----------|:------------:|:----------------:|:---------:|
| File content | ✅ Can see | ⚠️ Can decrypt | ❌ Cannot see |
| File name | ✅ Can see | ✅ Can see | ✅ Can see |
| File size | ✅ Can see | ✅ Can see | ✅ Exact size (ciphertext is 48 bytes longer) |
| File type (MIME) | ✅ Can see | ✅ Can see | ⚠️ Not from the content, but the file name usually shows it |
| Note | ✅ Can see | ✅ Can see | ✅ Can see |
| Password | N/A | ✅ Hash stored | ❌ Never sent |
| IP address | ⚠️ Keyed hash, in memory only | ⚠️ Keyed hash, in memory only | ⚠️ Keyed hash, in memory only |
| User identity | ⚠️ Only with Discord login | ⚠️ Only with Discord login | ⚠️ Only with Discord login |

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
| Note | ✅ Yes, if written | Server + link holder | Until expiry | Shown on the download page |
| Keyed hash of the Discord ID | ⚠️ Only if logged in | Server only | Until expiry | Lists the file in the dashboard |
| Upload timestamp | ✅ Yes | Server only | Until expiry | Expiration calculation |
| Expiry timestamp | ✅ Yes | Server + link holder | Until expiry | User information |
| Download count | ✅ Yes | Server + link holder | Until expiry | Statistics |
| Delete token | ✅ Yes | Server + uploader | Until expiry | Deletion authorization |

All of this is stored readable in every mode. End-to-end encryption covers the content only. File size is
not padded: the E2EE format adds exactly 48 bytes (version 4, salt 16, IV 12, GCM tag 16), so the original
size is known and can itself be identifying.

---

### 3. User Information

| Data Point | Collected | Stored | Notes |
|------------|-----------|--------|-------|
| IP Address | ✅ Processed | ❌ Not in the database | Kept in memory as a keyed hash, see below |
| Discord account | ⚠️ Only if you log in | ⚠️ Keyed hash of the ID, username, first and last login | Optional; deleted on request or after 12 months without a login |
| Email | ❌ Never | N/A | Not requested from Discord either |
| Browser fingerprint | ❌ Never | N/A | No fingerprinting; the fingerprint test shows its result in the browser only |
| Cookies (tracking) | ❌ Never | N/A | No tracking cookies |
| User agent | ⚠️ Read | ❌ Not stored | Tells automated requests from browsers; there is no web access log |

#### IP Address Handling

```
Request IP → HMAC-SHA256 with a server secret → in-memory caches only (gone after a restart)
                                                    ├── Rate limits and failed attempts (minutes to hours)
                                                    ├── Abuse score and blocks (blocks set by the team can last longer)
                                                    └── Bot recognition (at most 24 hours)
```

**Bot recognition links uploads to that hash.** For a client that uploaded something or did something
suspicious, the hash is linked for at most 24 hours to its recent uploads (ID, size, content fingerprint;
for E2EE files the size alone) and to failed or refused requests. The team sees this under a
pseudonym, never the address, and can block the hash or remove the uploads. See `BotPatternService.java`.

The operational log notes the first ten characters of the hash with each upload.

A keyed hash is a pseudonym, not anonymity: while it exists, requests from the same address can be
recognised as such.

**We explicitly do NOT:**
- Store raw IP addresses (held in memory only, for ten minutes at most: connection details of a direct transfer, and resolvers in the DNS leak test, see section 6)
- Write the hash of an address to the database
- Link files to a person, unless they log in with Discord
- Use tracking cookies or third-party analytics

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
| File ID | Whoever asks for that ID | Stored with the entry |
| File size | Public | Size of the stored file |
| Encrypted in the browser or CLI | Public | Yes or no |
| Metadata hash | Not published | SHA-256 of metadata fields |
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

### 6. Privacy Tools

| Tool | What reaches the server | Who else learns something |
|------|-------------------------|---------------------------|
| Metadata remover, scanner, redactor | Nothing | Nobody |
| File and text encryption, steganography | Nothing | Nobody |
| Password and passphrase generator | Nothing | Nobody |
| Hash generator, integrity checker | Nothing | Nobody |
| Browser fingerprint test | Nothing | Nobody |
| WebRTC leak test | A request for the address the server sees; not the result | Cloudflare (STUN) sees the IP address |
| DNS leak test (optional) | The addresses of the DNS resolvers that look up the test names | The resolvers see the test names |

Opening a tool is counted as a page view, like any other page.

The DNS leak test holds addresses in readable form (as direct transfers do): those of the resolvers, in
memory, for ten minutes. For someone who runs their own resolver this can be their own address. It is not
linked to the visitor's hashed address. See `DnsLeakService.java`.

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
| Trust server with metadata | ✅ Required | ✅ Required | ✅ Required (name, size, note) |
| Trust TLS implementation | ✅ Required | ✅ Required | ⚠️ For metadata only |
| Trust client crypto | N/A | N/A | ✅ Required |
| Trust server crypto | ✅ At-rest only | ✅ Full | ✅ At-rest layer only |

---

## What We Cannot Do (by design)

### Even with Full Database & File System Access

1. **Read E2EE file contents** — No key material available
2. **Name the uploader** — Without a Discord login, no identifier is stored with a file; with one, a keyed hash of the Discord ID and the username are
3. **Link uploads to IP addresses from the database** — Only the running server links uploads to a keyed hash, in memory and for at most 24 hours
4. **Recover E2EE passwords** — Password never transmitted to server
5. **Provide decrypted E2EE files to law enforcement** — Mathematically impossible
6. **Track visitors who do not log in** — No persistent identifiers
7. **Verify E2EE file types** — Only the file name hints at them
8. **Modify files undetected** — GCM authentication tags + transparency log

### With Root Server Access

| Action | Plain | Server-Encrypted | E2EE |
|--------|-------|------------------|------|
| Read current files | ✅ Possible | ⚠️ Need env key | ❌ Impossible |
| Read historical files | ❌ Deleted | ❌ Deleted | ❌ Impossible |
| Intercept new uploads | ✅ Possible | ✅ Possible | ❌ Pre-encrypted |
| Identify uploaders | ⚠️ Discord login, or recent uploads per address hash in memory | ⚠️ Same | ⚠️ Same |
| Forge transparency log | ⚠️ Detectable | ⚠️ Detectable | ⚠️ Detectable |

---

## Operator Transparency Commitment

### Data We Collect
- File content (encrypted at rest)
- File metadata (name, size, type, note, timestamps)
- Cryptographic hashes (for blocklist, transparency)
- BCrypt password hashes (server-encrypted mode only)
- Keyed hashes of IP addresses, in memory only: rate limiting, abuse protection, bot recognition
- With a Discord login: keyed hash of the ID, username, first and last login
- Usage statistics without any client identifier (kind of event, time, size, a short label)

### Data We Explicitly Do NOT Collect
- IP addresses of visitors in readable form
- Email addresses
- Passwords of accounts (the login runs at Discord)
- Browser fingerprints
- Tracking cookies
- Geographic location
- Referrer URLs

### Data We Cannot Access (E2EE mode)
- File content
- Original file structure
- Password or derived key

---

## Verification

### How to Verify These Claims

1. **Transparency Log**: Query `/api/v1/transparency/public-log` to see log structure
2. **Crypto Manifest**: Check `/api/v1/crypto/manifest` for algorithm details
3. **Signed Tree Head**: Verify at `/api/v1/transparency/sth`
4. **Source Code**: Review FileEncryptionService.java and crypto.js
5. **Network Inspection**: Use browser dev tools to confirm password never sent (E2EE mode)

### Crypto Badge API

For any file, retrieve its security status:
```
GET /api/v1/crypto/manifest/{fileId}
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
| Does tmp0.cc store my IP? | **Not in the database** — A keyed hash is held in memory for rate limiting, abuse protection and bot recognition |
| Can tmp0.cc identify me? | **Not by name** without a login — With a Discord login, uploads are linked to a keyed hash of your ID and your username |
| Can tmp0.cc see the name and size of my E2EE file? | **Yes** — Name, exact size and note are readable |
| Can tmp0.cc comply with data requests? | **Limited** — Metadata yes, E2EE content no |
| Can files be modified without detection? | **No** — GCM tags + Merkle tree prevent tampering |
| Can I verify tmp0.cc's claims? | **Yes** — Public transparency log + crypto manifest |

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial visibility matrix |
| 1.1 | 2026-12 | Corrected: E2EE file size is exact, not padded; name and note are readable; what hashed addresses are used for, including bot recognition; optional Discord login; endpoint names |
| 1.2 | 2026-12 | Privacy tools, resolver addresses in the DNS leak test |
