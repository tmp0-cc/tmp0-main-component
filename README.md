# tmp0.cc

Temporary file and text sharing without an account. This is the source code behind
[tmp0.cc](https://tmp0.cc).

- **With a password** set on the website, a file is encrypted in your browser (AES-256-GCM, key
  derived with Argon2id). The server only receives ciphertext.
- **Without a password**, and for pastes, the server can read the content. Files are then
  encrypted by the server before they are stored.
- Files are **not scanned for malware** on tmp0.cc.

## Where to look

| Question | Code |
|---|---|
| How does the browser encrypt? | `src/main/resources/static/js/crypto.js`, `upload.js`, `download.js` |
| How do the privacy tools work? | `src/main/resources/static/js/tools`, tested by `frontend/tools.test.mjs` |
| Who answers the DNS leak test? | `src/main/java/cc/tmp0/service/DnsLeakService.java` |
| How does the command line tool encrypt? | `cli/tmp0.js` |
| How does the server encrypt and store? | `src/main/java/cc/tmp0/security/FileEncryptionService.java`, `service/FileStorageService.java`, `service/BlobStore.java` |
| What happens to IP addresses? | `src/main/java/cc/tmp0/security/RateLimiterService.java`, `AbuseDetectionService.java`, `BotPatternService.java`, `util/IpUtils.java` |
| What is logged publicly? | `src/main/java/cc/tmp0/service/TransparencyLogService.java` |

The file format, the threat model and what the server can and cannot see are described in
[docs/security](docs/security/README.md).

## What is not in here

Credentials, the upload patterns and hash blocklist used against abuse, and the factor applied to the
bot detection thresholds (`DETECTION_TOLERANCE`). The code that uses them is here.

This repository is an export of a private one, so its history only contains the published versions.
Source code cannot prove what a server runs. For sensitive files, use a password or the command
line tool.

## Build and run

You need JDK 25, PostgreSQL and an S3-compatible bucket. The tests also need Docker.

```
./gradlew bootJar
./start.example.sh
```

**Every start deletes all files and pastes**, and everything below `S3_PREFIX` in the bucket. Use
a bucket or prefix of its own.

## Security reports

security@tmp0.cc, English or German. Please do not open a public issue for a vulnerability.

## Licence

[GPL-3.0](LICENSE). The command line tool in `cli/` is under the MIT licence. Libraries in
`src/main/resources/static/vendor` keep their own licences.
