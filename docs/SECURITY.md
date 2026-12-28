# Threat model

stegacrypt combines established encryption primitives with an intentionally simple image-carrier format. It is not an independent cryptographic primitive, an anonymous transport, or a product suitable for high-risk communication. It has not undergone an independent security audit.

## Assumptions

A sender obtains the intended recipient's public key over an authenticated channel, confirms its fingerprint independently, and operates on a trustworthy computer. The recipient keeps their private key and passphrase secret. Standard cryptography and image-decoder libraries are up to date. File operations occur in directories controlled by the user, on a filesystem supporting the required atomic operations.

## Properties

- AES-GCM authenticates ciphertext and framing, and protects confidentiality using a fresh AES key per envelope. RSA-OAEP wraps this key for the recipient.
- Encrypted RSA private-key PEM is the default. Output files have restricted POSIX permissions; Windows ACLs are controlled by the operating system and destination.
- Image input is bounded by bytes and dimensions; only specific decoders are enabled. The envelope parser validates length before cryptography.
- Output is staged in the destination directory, flushed and published atomically. No-clobber publication uses a hard link and fails closed when unsupported. An explicit force operation uses atomic replacement. Key-pair creation refuses existing paths.
- Input metadata is not intentionally copied to the PNG. The image itself and filesystem attributes can still contain identifying information.

## Non-goals

- No steganalysis resistance, deniability or anonymity: LSB embeddings and length prefixes can be found, and image transfers may be observable. The recipient fingerprint and plaintext length are visible to anyone who parses the envelope.
- No sender authentication: anyone with the recipient's public key can create a valid encrypted envelope.
- No forward secrecy: a later compromise of a stored private key may expose previously saved envelopes.
- No robustness to lossy encoding, cropping, resizing, filters or recompression. Send or store carriers as original lossless files.
- No secure erasure, memory locking, process isolation, or protection from malware, privileged processes or local adversaries modifying output directories concurrently.
- No crash-consistent two-file transactions: private and public key files are individually published atomically; abrupt interruption between the two publications can leave a private key without its public counterpart. Directory fsync and guaranteed power-loss durability are not claimed.
- Format restrictions reduce decoder exposure but do not eliminate bugs in native decoding dependencies. Current library updates and advisories remain important.

## Current dependency status

Checked 28 December 2026: [CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) affects Pillow through 13.0.0 and lists no patched version. It concerns signed integer division or modulo inside Pillow's ImageMath facility, which can cause a process crash. This project does not invoke ImageMath and rejects TIFF (a source of signed integer image data) in the decoder allowlist. The regression suite tests rejection of a signed-integer TIFF. That narrows the reachable application surface; it does **not** patch the dependency or justify suppressing the advisory. Upgrade to an officially fixed release when available.

For sensitive production workflows, use independently reviewed tools and established protocols instead of this experimental project.

Report a suspected vulnerability privately through GitHub's available maintainer reporting mechanism, if enabled; avoid publishing private keys, real encrypted images or sensitive content in an issue.
