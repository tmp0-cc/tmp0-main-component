# tmp0.cc Transparency Log

> Version 1.0 | February 2026
> Classification: Public

This document describes the cryptographic transparency logging system used by tmp0.cc, including the Merkle tree structure and public verification endpoints.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Design Principles](#2-design-principles)
3. [Log Entry Structure](#3-log-entry-structure)
4. [Hash Chain](#4-hash-chain)
5. [Merkle Tree](#5-merkle-tree)
6. [Signed Tree Head (STH)](#6-signed-tree-head-sth)
7. [Public Verification Endpoints](#7-public-verification-endpoints)
8. [Verification Procedures](#8-verification-procedures)
9. [Privacy Guarantees](#9-privacy-guarantees)
10. [API Reference](#10-api-reference)

---

## 1. Overview

### 1.1 Purpose

The transparency log provides:

- **Auditability**: All file operations are logged
- **Tamper-evidence**: Any modification is cryptographically detectable
- **Non-repudiation**: Operators cannot deny actions recorded in the log
- **Public verification**: Anyone can verify log integrity

### 1.2 Inspiration

Based on Certificate Transparency (RFC 6962) principles, adapted for file operations.

### 1.3 Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      TRANSPARENCY LOG SYSTEM                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────┐  │
│  │   Upload     │    │   Download   │    │      Delete          │  │
│  │   Event      │    │   Event      │    │      Event           │  │
│  └──────┬───────┘    └──────┬───────┘    └──────────┬───────────┘  │
│         │                   │                       │               │
│         └───────────────────┼───────────────────────┘               │
│                             ▼                                        │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                   Log Entry Creation                         │   │
│  │  • Generate entry hash                                       │   │
│  │  • Link to previous entry (hash chain)                       │   │
│  │  • Sign entry with HMAC                                      │   │
│  │  • Update Merkle tree                                        │   │
│  │  • Generate inclusion proof                                  │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                             │                                        │
│                             ▼                                        │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                     Merkle Tree                              │   │
│  │                                                               │   │
│  │                       [Root]                                  │   │
│  │                      /      \                                 │   │
│  │                   [H01]    [H23]                              │   │
│  │                  /    \   /    \                              │   │
│  │                [E0] [E1] [E2] [E3]                            │   │
│  │                                                               │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                             │                                        │
│                             ▼                                        │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │              Public Verification Endpoints                    │   │
│  │  GET /api/v1/transparency/sth        (Signed Tree Head)      │   │
│  │  GET /api/v1/transparency/entries    (Log entries)           │   │
│  │  GET /api/v1/transparency/proof/{id} (Inclusion proof)       │   │
│  │  GET /api/v1/transparency/verify     (Chain verification)    │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 2. Design Principles

### 2.1 Append-Only

- Entries are **never modified** once written
- Entries are **never deleted** (except for scheduled expiration)
- Any modification attempt is cryptographically detectable

### 2.2 Cryptographic Linking

- Each entry contains hash of previous entry
- Breaking the chain invalidates all subsequent entries
- Forms an immutable audit trail

### 2.3 Privacy-Preserving

- No personally identifiable information (PII)
- Only hashes, the file ID, the size, the time and whether the client encrypted it are stored
- File contents never included

### 2.4 Publicly Verifiable

- All verification data is public
- No authentication required to verify
- External auditors can verify independently

---

## 3. Log Entry Structure

### 3.1 Entry Fields

| Field | Type | Description |
|-------|------|-------------|
| `logId` | UUID | Unique identifier for this entry |
| `operationType` | Enum | UPLOAD, DOWNLOAD, DELETE, ACCESS |
| `timestamp` | ISO 8601 | When the operation occurred |
| `contentHash` | SHA-256 | Hash of the encrypted file content |
| `metadataHash` | SHA-256 | Hash of operation metadata |
| `entryHash` | SHA-256 | Hash of this entry's data |
| `previousHash` | SHA-256 | Hash of previous entry (chain link) |
| `signature` | HMAC-SHA256 | Server signature of entry hash |
| `merkleRoot` | SHA-256 | Current Merkle tree root after this entry |
| `inclusionProof` | String[] | Proof of inclusion in Merkle tree |
| `treeSize` | Long | Total entries in tree when this was added |

### 3.2 Example Entry

```json
{
  "logId": "550e8400-e29b-41d4-a716-446655440000",
  "operationType": "UPLOAD",
  "timestamp": "2026-02-02T14:30:00Z",
  "contentHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "metadataHash": "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
  "entryHash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "previousHash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
  "signature": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
  "merkleRoot": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
  "inclusionProof": [
    "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
    "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"
  ],
  "treeSize": 42
}
```

---

## 4. Hash Chain

### 4.1 Chain Construction

```
Entry[0]                Entry[1]                Entry[2]
┌─────────────┐        ┌─────────────┐        ┌─────────────┐
│ logId       │        │ logId       │        │ logId       │
│ operation   │        │ operation   │        │ operation   │
│ timestamp   │        │ timestamp   │        │ timestamp   │
│ contentHash │        │ contentHash │        │ contentHash │
│ metadataHash│        │ metadataHash│        │ metadataHash│
│ prevHash=∅  │───────▶│ prevHash=H0 │───────▶│ prevHash=H1 │
│ entryHash=H0│        │ entryHash=H1│        │ entryHash=H2│
│ signature   │        │ signature   │        │ signature   │
└─────────────┘        └─────────────┘        └─────────────┘
```

### 4.2 Entry Hash Calculation

```
entryHash = SHA256(
    logId +
    timestamp +
    contentHash +
    metadataHash +
    previousHash
)
```

### 4.3 Metadata Hash Calculation

```
metadataHash = SHA256(
    fileId + ":" +
    operationType + ":" +
    timestamp + ":" +
    fileSize + ":" +
    clientEncrypted
)
```

### 4.4 Chain Verification

To verify the chain:

```
for each entry[i] where i > 0:
    assert entry[i].previousHash == entry[i-1].entryHash
    assert SHA256(entry[i].fields) == entry[i].entryHash
    assert HMAC-SHA256(signingKey, entry[i].entryHash) == entry[i].signature
```

---

## 5. Merkle Tree

### 5.1 Structure

A binary hash tree where:
- **Leaf nodes**: Hash of log entries
- **Internal nodes**: Hash of concatenated child hashes
- **Root**: Single hash representing entire tree state

```
                         ┌─────────┐
                         │  Root   │ ← Merkle Root
                         │  H0123  │
                         └────┬────┘
                    ┌─────────┴─────────┐
                    │                   │
               ┌────┴────┐         ┌────┴────┐
               │   H01   │         │   H23   │
               └────┬────┘         └────┬────┘
              ┌─────┴─────┐       ┌─────┴─────┐
              │           │       │           │
         ┌────┴────┐ ┌────┴────┐ ┌────┴────┐ ┌────┴────┐
         │   H0    │ │   H1    │ │   H2    │ │   H3    │
         └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘
              │           │           │           │
         ┌────┴────┐ ┌────┴────┐ ┌────┴────┐ ┌────┴────┐
         │ Entry 0 │ │ Entry 1 │ │ Entry 2 │ │ Entry 3 │
         └─────────┘ └─────────┘ └─────────┘ └─────────┘
```

### 5.2 Hash Calculation

```
Leaf:     H(entry) = SHA256(entry.entryHash)
Internal: H(left, right) = SHA256(left + right)
```

### 5.3 Inclusion Proof

To prove Entry 1 is in the tree:

```
Proof Path: [H0, H23]

Verification:
1. H1 = SHA256(Entry1.entryHash)
2. H01 = SHA256(H0 + H1)        ← Use H0 from proof
3. Root = SHA256(H01 + H23)     ← Use H23 from proof
4. Assert Root == Published Merkle Root ✓
```

### 5.4 Proof Directions

```json
{
  "inclusionProof": [
    {"hash": "abc123...", "direction": "left"},
    {"hash": "def456...", "direction": "right"}
  ]
}
```

Directions indicate where to place the proof hash during verification:
- `left`: proof_hash + computed_hash
- `right`: computed_hash + proof_hash

---

## 6. Signed Tree Head (STH)

### 6.1 Purpose

The STH represents the current state of the log and is signed by the server, providing a commitment to the log contents.

### 6.2 STH Structure

```json
{
  "treeSize": 1000,
  "timestamp": "2026-02-02T15:00:00Z",
  "sha256RootHash": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
  "signature": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"
}
```

### 6.3 STH Signature

```
signatureData = treeSize + ":" + timestamp + ":" + sha256RootHash
signature = HMAC-SHA256(signingKey, signatureData)
```

### 6.4 STH Consistency

External auditors should:
1. Cache previous STHs
2. Compare new STH with cached versions
3. Verify tree only grows (never shrinks, except for scheduled expiration)
4. Verify consistency proofs between STHs

---

## 7. Public Verification Endpoints

### 7.1 Endpoint Overview

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/transparency/sth` | GET | Get current Signed Tree Head |
| `/api/v1/transparency/public-log?limit=50` | GET | Recent log entries (at most 100) |
| `/api/v1/transparency/log/{fileId}` | GET | Latest entry of a file |
| `/api/v1/transparency/verify/{fileId}` | GET | Verify the entry of a file |
| `/api/v1/transparency/verify/entry/{logId}` | GET | Verify a specific entry |
| `/api/v1/transparency/stats` | GET | Number of entries per operation |

### 7.2 Visual Verification Dashboard

For non-technical users, all transparency data is accessible via the **Verification Page** at [`/verify`](/verify):

- **File Lookup**: Enter a file ID to view its security badge and transparency log status
- **Hash Verification**: Drag & drop a downloaded file to compute and compare SHA-256
- **Transparency Log**: Browse the Signed Tree Head, recent entries, and statistics

### 7.3 No Authentication Required

All transparency endpoints are **public** and require no authentication:

```http
GET /api/v1/transparency/sth HTTP/1.1
Host: tmp0.cc
# No Authorization header needed
```

---

## 8. Verification Procedures

### 8.1 Verify Entry Hash

```javascript
function verifyEntryHash(entry) {
    const data = entry.logId + entry.timestamp + entry.contentHash +
                 entry.metadataHash + entry.previousHash;
    const computed = sha256(data);
    return computed === entry.entryHash;
}
```

### 8.2 Verify Entry Signature

```javascript
function verifySignature(entry, publicKey) {
    const signature = hmacSha256(publicKey, entry.entryHash);
    return constantTimeCompare(signature, entry.signature);
}
```

### 8.3 Verify Chain Integrity

```javascript
function verifyChain(entries) {
    for (let i = 1; i < entries.length; i++) {
        if (entries[i].previousHash !== entries[i-1].entryHash) {
            return { valid: false, brokenAt: i };
        }
    }
    return { valid: true };
}
```

### 8.4 Verify Inclusion Proof

```javascript
function verifyInclusionProof(entry, proof, merkleRoot) {
    let hash = sha256(entry.entryHash);

    for (const step of proof) {
        if (step.direction === 'left') {
            hash = sha256(step.hash + hash);
        } else {
            hash = sha256(hash + step.hash);
        }
    }

    return hash === merkleRoot;
}
```

### 8.5 Full Verification Checklist

```
□ Entry hash matches computed hash
□ Entry signature is valid
□ Previous hash matches prior entry's hash
□ Inclusion proof validates against Merkle root
□ Merkle root matches STH
□ STH signature is valid
□ Tree size is consistent (only grows)
```

---

## 9. Privacy Guarantees

### 9.1 What Is NOT Logged

| Data | Logged? | Reason |
|------|---------|--------|
| File content | ❌ No | Privacy, storage |
| IP addresses | ❌ No | Privacy |
| User identifiers | ❌ No | Privacy, also with a Discord login |
| File names | ❌ No | Privacy |
| Passwords | ❌ No | Security |
| Geographic location | ❌ No | Privacy |

### 9.2 What IS Logged

| Data | Logged? | Privacy Impact |
|------|---------|----------------|
| Content hash | ✅ Yes | Cannot derive content |
| Metadata hash | ✅ Yes | Cannot derive metadata |
| Operation type | ✅ Yes | UPLOAD/DOWNLOAD/DELETE only |
| Timestamp | ✅ Yes | When, not who |
| File ID | ✅ Yes | Who knows the ID can look up its entries; not in the public list |
| File size | ✅ Yes | Exact size of the stored file |
| Encrypted by the client | ✅ Yes | Yes or no |

### 9.3 Hash Irreversibility

Given only the hash, it is computationally infeasible to:
- Determine file content
- Identify the uploader
- Link multiple uploads to the same user
- Reconstruct any PII

---

## 10. API Reference

### 10.1 Get Signed Tree Head

```http
GET /api/v1/transparency/sth
```

**Response:**
```json
{
  "treeSize": 1000,
  "timestamp": "2026-02-02T15:00:00Z",
  "sha256RootHash": "b94d27b9...",
  "signature": "4e07408..."
}
```

### 10.2 List Entries

```http
GET /api/v1/transparency/entries?page=0&size=100
```

**Response:**
```json
{
  "content": [
    {
      "logId": "550e8400-...",
      "operationType": "UPLOAD",
      "timestamp": "2026-02-02T14:30:00Z",
      "contentHash": "e3b0c44...",
      "metadataHash": "d7a8fbb...",
      "entryHash": "9f86d08...",
      "previousHash": "a591a6d...",
      "signature": "4e07408...",
      "merkleRoot": "b94d27b...",
      "treeSize": 42
    }
  ],
  "totalElements": 1000,
  "totalPages": 10
}
```

### 10.3 Get Entry by ID

```http
GET /api/v1/transparency/entry/{logId}
```

**Response:**
```json
{
  "logId": "550e8400-...",
  "operationType": "UPLOAD",
  ...
}
```

### 10.4 Get Inclusion Proof

```http
GET /api/v1/transparency/proof/{logId}
```

**Response:**
```json
{
  "logId": "550e8400-...",
  "entryHash": "9f86d08...",
  "merkleRoot": "b94d27b...",
  "treeSize": 1000,
  "inclusionProof": [
    {"hash": "abc123...", "direction": "left"},
    {"hash": "def456...", "direction": "right"}
  ]
}
```

### 10.5 Verify Chain

```http
GET /api/v1/transparency/verify
```

**Response:**
```json
{
  "valid": true,
  "entriesChecked": 1000,
  "chainIntegrity": "INTACT",
  "merkleTreeValid": true,
  "signatureValid": true,
  "timestamp": "2026-02-02T15:00:00Z"
}
```

### 10.6 Verify Entry

```http
GET /api/v1/transparency/verify/{logId}
```

**Response:**
```json
{
  "logId": "550e8400-...",
  "valid": true,
  "checks": {
    "entryHashValid": true,
    "signatureValid": true,
    "chainLinkValid": true,
    "inclusionProofValid": true
  }
}
```

---

## Appendix A: External Auditing

### A.1 Monitoring Script Example

```python
#!/usr/bin/env python3
"""External transparency log monitor"""

import requests
import hashlib
import time

TMP0_BASE = "https://tmp0.cc"
CACHE_FILE = "sth_cache.json"

def get_sth():
    resp = requests.get(f"{TMP0_BASE}/api/v1/transparency/sth")
    return resp.json()

def verify_sth(sth, previous_sth):
    # Tree should only grow
    if sth['treeSize'] < previous_sth['treeSize']:
        raise Exception("Tree shrunk! Possible tampering.")

    # Verify signature
    data = f"{sth['treeSize']}:{sth['timestamp']}:{sth['sha256RootHash']}"
    # Note: External auditors cannot verify HMAC without key
    # They rely on consistency checks instead

    return True

def monitor():
    previous_sth = load_cache()

    while True:
        current_sth = get_sth()

        if previous_sth:
            verify_sth(current_sth, previous_sth)

        save_cache(current_sth)
        previous_sth = current_sth

        time.sleep(3600)  # Check hourly

if __name__ == "__main__":
    monitor()
```

### A.2 Verification Expectations

| Check | Expectation |
|-------|-------------|
| Tree size | Monotonically increasing |
| Timestamps | Chronological order |
| Hash chain | No breaks |
| Merkle root | Consistent with entries |
| STH timestamp | Recent (within SLA) |

---

## Appendix B: Glossary

| Term | Definition |
|------|------------|
| Hash chain | Linked list of cryptographic hashes |
| Inclusion proof | Path from leaf to root in Merkle tree |
| Merkle root | Top hash of Merkle tree |
| Merkle tree | Binary tree of cryptographic hashes |
| STH | Signed Tree Head - commitment to log state |
| Transparency log | Append-only, tamper-evident log |

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-02 | Initial transparency log documentation |
