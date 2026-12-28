# Binary format

The project version and binary format are intentionally independent. Software v3 writes envelope v2 and reads v1 and v2. All multi-byte integers are unsigned and big-endian.

## Carrier

1. Decode a lossless PNG with RGB or RGBA channels; take RGB values in row-major order. Alpha is excluded.
2. The first 32 channel LSBs encode the envelope length in bytes, most significant bit first.
3. Let `n` be the envelope length. Let `C = width * height * 3`. Reject unless `1 <= n <= min(8 MiB, floor((C - 32) / 8))`.
4. The following `8*n` payload bits are placed at RGB channel indices `32 + i*floor((C-32)/(8*n))`, for `0 <= i < 8*n`. Bits are serialized most significant first in every byte.

This layout intentionally matches the earlier v1 carrier encoding. It is deterministic and statistically detectable. It is not intended as anti-analysis technology.

## Envelope v2

| Field | Bytes | Description |
| :--- | ---: | :--- |
| Magic | 3 | ASCII `SGC` |
| Version | 1 | `0x02` |
| Suite | 1 | `0x01` (RSA-OAEP SHA-256/MGF1 SHA-256 + AES-256-GCM) |
| Wrapped key size | 2 | RSA modulus length: 256, 384 or 512 |
| Sealed data size | 4 | Plaintext size + 16-byte GCM authentication tag |
| Recipient key ID | 32 | SHA-256 of DER SubjectPublicKeyInfo |
| Wrapped key | 256 / 384 / 512 | RSA encryption of independent random 32-byte AES key |
| Nonce | 12 | Fresh random 96-bit GCM nonce |
| Sealed data | variable | AES-GCM ciphertext followed by its 16-byte tag |

The first 43 bytes and the wrapped key together form the exact additional authenticated data (AAD). The nonce is passed to GCM separately. OAEP uses a null label. The plaintext is opaque bytes and may be empty.

The parser rejects unknown versions and suites, invalid wrapped-key sizes, sealed lengths below the tag size, and all length discrepancies. The caller checks the recipient digest against the supplied key before unwrapping. Neither a valid-looking recipient digest nor a parsed envelope proves authenticity before GCM verifies.

## Legacy v1

The header is six bytes: magic, version `0x01`, and the two-byte wrapped-key size. Wrapped key, nonce and sealed data follow. Sealed size is derived from the carrier's exact envelope length. Header plus wrapped key is the AAD. The suite is implicitly equivalent to suite 1; there is no recipient ID. Previous software 2.x wrote this format. The original 1.x layout predates authenticated envelopes and is unsupported.

## Error behavior

- Bounds or header errors: `FormatError` / `CapacityError`.
- Recipient mismatch, RSA unwrap failure or invalid GCM tag: `DecryptionError`.
- No user-specified output is created by reveal until successful authentication.
