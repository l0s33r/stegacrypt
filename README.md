# stegacrypt

[![CI](https://github.com/l0s33r/stegacrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/l0s33r/stegacrypt/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Version](https://img.shields.io/github/v/tag/l0s33r/stegacrypt?label=version&sort=semver)
![License](https://img.shields.io/badge/license-GPL--3.0-green)

A command-line utility that **encrypts a message with the recipient's public key
and hides it in a PNG image**. The carrier looks like an ordinary image, and
only the holder of the private key can read the message.

```mermaid
flowchart LR
    M["Message"] -->|"AES-256-GCM, random key"| CT["Ciphertext + GCM tag"]
    K["Random AES key"] -->|"RSA-OAEP, SHA-256, recipient's public key"| WK["Wrapped key"]
    CT --> P["Payload: header + wrapped key + nonce + ciphertext"]
    WK --> P
    P -->|"LSB across R/G/B channels at uniform intervals"| IMG["secret.png"]
```

## Features

- **Hybrid encryption:** the message uses AES-256-GCM; its key is encrypted with
  RSA-OAEP (SHA-256). Message length is limited only by image size.
- **Integrity verification:** if the embedded data is modified or corrupted,
  decryption fails rather than producing garbage.
- **Minimal visual changes:** only the least significant bits of color channels
  are changed (at most 1 out of 255 per channel); the bits are spread evenly
  across the image. Alpha channels and ICC profiles are preserved.
- **Key protection:** private keys are password-encrypted and saved with
  `0600` permissions; RSA keys smaller than 2048 bits are rejected.
- **Safe defaults:** nothing is overwritten without `--force`, and JPEG output
  is prohibited (it would destroy the hidden data).
- Any input format Pillow supports (PNG, JPEG, BMP, WebP, GIF first frame);
  output is always PNG.

## Installation

Python 3.10 or newer is required.

```bash
git clone https://github.com/l0s33r/stegacrypt.git
cd stegacrypt
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install .
```

After installation, the `stegacrypt` command (and `python -m stegacrypt`) is available.

## Quick start

Bob wants to receive secret messages from Alice.

**1. Bob generates his keys**

The following console transcripts retain the application's localized output.

```console
$ stegacrypt keygen bob
Пароль для закрытого ключа:
Повторите пароль:
Закрытый ключ (никому не показывайте): bob_private.key
Открытый ключ (его можно отправлять):  bob_public.key
```

Bob sends `bob_public.key` to Alice by any means: it is not secret.
Only Bob keeps `bob_private.key`.

**2. Alice hides a message in an image**

```console
$ stegacrypt encrypt -i examples/cover.jpeg -k bob_public.key -o secret.png -m "Встречаемся в полночь"
Готово: 40 байт сообщения спрятано в secret.png (в изображении 458 байт).
Отправляйте файл как есть: мессенджеры, которые пережимают картинки, разрушают данные.
```

**3. Bob retrieves the message**

```console
$ stegacrypt decrypt -i secret.png -k bob_private.key
Пароль для bob_private.key:
Встречаемся в полночь
```

For Bob to reply to Alice, she needs to create her own keys
(`stegacrypt keygen alice`) and send him `alice_public.key`.

> Send `secret.png` **as a file or document**. Messaging applications that
> recompress pictures ("send as photo") destroy the hidden data.

## How it works

Key and message exchange does not require a server: the public key can be
transmitted through any channel, and the image is sent as a file.
Only the recipient's private key must remain secret.

```mermaid
sequenceDiagram
    participant B as Bob — recipient
    participant A as Alice — sender
    B->>B: stegacrypt keygen bob (password, permissions 0600)
    B->>A: bob_public.key — public key, not secret
    A->>A: AES-GCM + RSA-OAEP + LSB → secret.png
    A->>B: secret.png as file/document, without recompression
    B->>B: stegacrypt decrypt, password → original message
```

## Commands

| Command | Description |
|---|---|
| `stegacrypt keygen NAME` | Creates `NAME_private.key` and `NAME_public.key`. Options: `--bits` (default 3072, minimum 2048), `--out-dir`, `--no-passphrase`, `--force`. |
| `stegacrypt encrypt -i IMAGE -k PUBLIC_KEY -o RESULT.png` | Encrypts and hides a message. Text is read from `-m "..."`, a file `-f FILE`, stdin (`echo hi \| stegacrypt encrypt ...`), or entered at the prompt. |
| `stegacrypt decrypt -i IMAGE -k PRIVATE_KEY` | Extracts and decrypts the message. With `-o FILE`, writes the message to a file (including non-text data). |
| `stegacrypt capacity IMAGE [-k PUBLIC_KEY]` | Shows how much data fits into an image. |

See `stegacrypt --help` and `stegacrypt COMMAND --help` for details.

### Private key passphrase

By default the passphrase is requested interactively. Scripts can set the
`STEGACRYPT_PASSPHRASE` environment variable, but environment variables may be
visible to other processes and may end up in shell history.

## How much data can be hidden?

An image holds 3 bits per pixel, minus the 4-byte header. Encryption overhead
is deducted from this capacity: about 420 bytes for a 3072-bit key and about
290 bytes for a 2048-bit key.

| Image size | Capacity |
|---|---|
| 800 × 600 | ≈ 180 KB |
| 1920 × 1080 | ≈ 778 KB |
| 3840 × 2160 | ≈ 3.1 MB |

A small image is sufficient for ordinary text messages. Use
`stegacrypt capacity` to find the exact capacity for your image and key pair.

## Security and limitations

What is protected:

- Message **confidentiality and integrity**: AES-256-GCM uses a fresh random
  key for each message, wrapped with RSA-OAEP.
- The **private key** is stored encrypted with restricted permissions.

What the utility does **not** do:

- **It does not hide the fact of transmission from a specialist.** LSB
  steganography can be detected by statistical analysis (steganalysis).
  Encryption protects the content; the image only makes the transfer less
  obvious at first glance.
- **It does not authenticate the sender.** Anyone who knows Bob's public key
  can create a message pretending to be Alice. The format does not yet support signatures.
- **It does not provide forward secrecy.** If Bob's private key leaks, all
  previously retained messages can also be read.
- **It does not survive image recompression.** Resizing, JPEG conversion,
  filters, and messaging-app compression destroy the hidden data.
- **It has not undergone an independent audit.** For serious applications, use
  proven tools (such as [age](https://github.com/FiloSottile/age) or GnuPG).

Private keys must not be committed: `*.key` has been added to `.gitignore`.

### Format roadmap (not implemented)

- Optional sender signatures (Ed25519); currently anyone with a public key
  can create a message claiming to be from someone else.
- Multi-recipient support: wrap one AES key for several recipients in one payload.
- Both features require format version v3 and backward-compatible reading of v2.

## Data format

For anyone curious, or anyone who wants to write a compatible implementation.
All numbers are big-endian.

**In the image (LSB in R, G, B channels, one bit per channel):**

| Field | Location |
|---|---|
| Payload length in bytes, 32 bits | First 32 channels |
| Payload bits | At intervals of `(total_channels − 32) // (8 × length)`, starting at channel 32 |

**Payload:**

| Field | Size |
|---|---|
| Magic `SGC` | 3 bytes |
| Format version (currently 1) | 1 byte |
| Wrapped AES key length | 2 bytes |
| Wrapped AES key (RSA-OAEP, SHA-256) | RSA key size |
| Nonce | 12 bytes |
| Ciphertext + GCM tag | Message length + 16 bytes |

Everything before the nonce is passed to GCM as AAD.

## Library usage

```python
from stegacrypt import core

core.hide("cover.jpeg", "bob_public.key", "Hello!".encode(), "secret.png")
message = core.reveal("secret.png", "bob_private.key", passphrase=b"password")
print(message.decode())
```

## Development

```bash
python -m pip install -e '.[dev]'
ruff check src tests
pytest
```

Expected result: 45 passed, 1 skipped (the POSIX key-permissions test is skipped
on Windows), and no Ruff findings.

```text
src/stegacrypt/
├── cli.py      # command line
├── core.py     # hide() and reveal()
├── crypto.py   # AES-GCM + RSA-OAEP, payload format
├── keys.py     # key generation and loading
├── stego.py    # LSB embedding and extraction
└── errors.py   # exceptions
tests/          # pytest
examples/       # test image
```

## Migrating from version 1.x

Version 2.0 is incompatible with the former format because data used to be
written into the red channel of the first rows, without encryption of the AES
key or integrity verification.

- **Keys still work:** PEM format is unchanged, and both `*_private.key` and
  `*_public.key` from 1.x can be used without modification.
- **Old images cannot be read by version 2.** Use the earlier release (see the
  repository tag `v1.0`) for those images.
- The scripts `encrypt.py`, `decrypt.py`, and `key_manager.py` have been
  replaced by `stegacrypt encrypt`, `stegacrypt decrypt`, and `stegacrypt keygen`.

## License

[GPL-3.0](LICENSE)
