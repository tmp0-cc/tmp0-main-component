# tmp0.cc Security Documentation

> Phase 0: Foundation Hardening
> Version 1.0 | February 2026

This directory contains comprehensive security and cryptographic documentation for tmp0.cc, establishing the trust baseline for the platform.

---

## Documents

### 1. [Threat Model](./THREAT-MODEL.md)
Complete threat analysis using:
- **STRIDE** - Security threat framework (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
- **LINDDUN** - Privacy threat framework (Linkability, Identifiability, Non-repudiation, Detectability, Disclosure, Unawareness, Non-compliance)
- Trust boundaries and attack surface analysis
- Mitigations matrix

### 2. [Visibility Matrix](./VISIBILITY-MATRIX.md)
Transparency documentation covering:
- **"What we can see"** - Data accessible to tmp0.cc
- **"What we cannot see"** - Data that is cryptographically protected
- Per-encryption-tier visibility breakdown
- Privacy tools: what each one sends, and to whom
- Operator transparency commitment

### 3. [Encryption Tiers](./ENCRYPTION-TIERS.md)
Clear separation of encryption modes:
- **Tier 1: Plain Upload** - At-rest encryption only
- **Tier 2: Server-Encrypted** - Password-protected with server verification
- **Tier 3: True E2EE** - Zero-knowledge client-side encryption
- Trust model comparison and usage guidelines

### 4. [Crypto Whitepaper](./CRYPTO-WHITEPAPER.md)
Public cryptographic specification:
- Algorithm specifications (AES-256-GCM, Argon2id, SHA-256)
- Key derivation parameters
- Binary format specifications
- Implementation references
- Security analysis

### 5. [Transparency Log](./TRANSPARENCY-LOG.md)
Audit logging system documentation:
- Merkle tree architecture
- Hash chain construction
- Signed Tree Head (STH)
- Public verification endpoints
- External auditing procedures

---

## Quick Reference

### Encryption Algorithms

| Component | Algorithm | Key Size |
|-----------|-----------|----------|
| Client E2EE | AES-256-GCM | 256-bit |
| Server at-rest | AES-256-GCM | 256-bit |
| Key derivation | Argon2id | 256-bit output |
| Password hash | BCrypt | - |
| Content hash | SHA-256 | 256-bit |
| Signatures | HMAC-SHA256 | 256-bit |

### Security Guarantees by Mode

| Guarantee | Plain | Server-Encrypted | E2EE |
|-----------|:-----:|:----------------:|:----:|
| Transport encryption | ✅ | ✅ | ✅ |
| At-rest encryption | ✅ | ✅ | ✅✅ |
| Password protection | ❌ | ✅ | ✅ |
| Zero-knowledge | ❌ | ❌ | ✅ |
| Virus scanning | ❌ | ❌ | ❌ |

### Public Verification Endpoints

```
GET /api/v1/crypto/manifest       - Cryptographic parameters
GET /api/v1/crypto/manifest/{fileId} - Per-file security badge
GET /api/v1/transparency/sth      - Signed Tree Head
GET /api/v1/transparency/public-log - Recent log entries
GET /api/v1/transparency/verify/{fileId} - Verify the entry of a file
```

The text and file encryption under `/tools` uses the same E2EE format as uploads (see the whitepaper);
encrypted text is that format in Base64.

---

## Trust Baseline

This documentation establishes the **trust baseline** for tmp0.cc:

1. **Cryptographic transparency** - All algorithms and parameters are public
2. **Verifiable operations** - Transparency log allows external auditing
3. **Clear privacy guarantees** - Explicit documentation of data visibility
4. **Defense in depth** - Multiple layers of protection
5. **Zero-knowledge for content** - with a password on the website, the server never receives a readable file; name and note stay readable

---

## Verification

All claims in this documentation can be verified:

- **Verification page**: Use [/verify](/verify) for visual file lookup, hash verification, and transparency log browsing
- **Download page**: Each file shows a collapsible Security Verification Badge with encryption details, scan status, and transparency log status
- **File integrity**: After download, SHA-256 is automatically computed and compared with the stored hash
- **Source code**: Review the implementations at [github.com/tmp0-cc/tmp0-main-component](https://github.com/tmp0-cc/tmp0-main-component)
- **Crypto manifest**: Query `/api/v1/crypto/manifest`
- **Transparency log**: Monitor via public endpoints or browse at [/verify](/verify)

---

## Contact

For security inquiries, vulnerability reports, or questions about this documentation, please use responsible disclosure channels.
