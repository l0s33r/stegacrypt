**English** · [Русский](README.ru.md)

<p align="center">
  <img src="assets/header.svg" width="100%" alt="stegacrypt — authenticated encryption in PNG carriers">
</p>

<p align="center">
  <a href="https://github.com/l0s33r/stegacrypt/actions/workflows/ci.yml"><img src="https://github.com/l0s33r/stegacrypt/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/l0s33r/stegacrypt/releases/tag/v3.0.0"><img src="https://img.shields.io/badge/release-v3.0.0-87364b?style=flat-square" alt="Release v3.0.0"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-33343a?style=flat-square" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-GPL--3.0-33343a?style=flat-square" alt="GPL-3.0">
  <img src="https://img.shields.io/badge/format-v2-763447?style=flat-square" alt="Envelope format v2">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/FORMAT.md">Binary format</a> ·
  <a href="docs/SECURITY.md">Threat model</a> ·
  <a href="#development">Development</a>
</p>

# stegacrypt — PNG steganography & authenticated encryption

**stegacrypt** is a local command-line tool and Python library for encrypting files or messages with AES-256-GCM and RSA-OAEP, then embedding the authenticated envelope into a lossless PNG image. It separates cryptography, binary framing, image I/O and safe file publication so each layer can be independently tested and understood.

This is an experimental implementation for learning, interoperability, and software-engineering demonstration. **It is not a covert-communication system or an audited security product.** Plain LSB embedding is detectable, and image recompression destroys the data.

## Quickstart

Python 3.10 or newer. Install the published wheel from [GitHub Releases](https://github.com/l0s33r/stegacrypt/releases/tag/v3.0.0) (recommended in a Python virtual environment):

```shell
python -m pip install https://github.com/l0s33r/stegacrypt/releases/download/v3.0.0/stegacrypt-3.0.0-py3-none-any.whl
stegacrypt --version
```

The wheel installs the Python package and resolves its declared cryptography and Pillow dependencies from the configured package index. Read the [threat model and current dependency advisory](docs/SECURITY.md) before use.

**Download and verify:** download the [wheel](https://github.com/l0s33r/stegacrypt/releases/download/v3.0.0/stegacrypt-3.0.0-py3-none-any.whl), [source distribution](https://github.com/l0s33r/stegacrypt/releases/download/v3.0.0/stegacrypt-3.0.0.tar.gz), and [SHA256SUMS](https://github.com/l0s33r/stegacrypt/releases/download/v3.0.0/SHA256SUMS) to one directory. Verify the files before installing:

- Linux: `sha256sum -c SHA256SUMS`
- macOS: `shasum -a 256 -c SHA256SUMS`
- Windows PowerShell: `Get-FileHash .\stegacrypt-3.0.0-py3-none-any.whl -Algorithm SHA256` and compare it with the corresponding line in `SHA256SUMS`.

Then run `python -m pip install ./stegacrypt-3.0.0-py3-none-any.whl`. These are Python packages, not signed native executables. The checksums verify file contents against the published manifest; they are not a cryptographic publisher signature.

For development from source instead:

```shell
git clone https://github.com/l0s33r/stegacrypt.git
cd stegacrypt
python -m pip install .
```

Choose a suitable image and save it as `cover.jpeg` (or download the [example cover](https://github.com/l0s33r/stegacrypt/blob/v3.0.0/examples/cover.jpeg)). Runtime is local; no accounts or servers are needed.

Generate a recipient key pair. Private keys are passphrase-protected by default.

```console
$ stegacrypt keygen recipient
Private key passphrase:
Repeat passphrase:
            public key  recipient_public.key
           private key  recipient_private.key
           fingerprint  <64 hexadecimal characters>
```

Inspect the public-key fingerprint by a trusted channel, then measure and encrypt:

```shell
stegacrypt fingerprint recipient_public.key
stegacrypt capacity cover.jpeg -k recipient_public.key
stegacrypt hide -i cover.jpeg -k recipient_public.key -o carrier.png -m "Hello, world."
stegacrypt inspect carrier.png --json
```

Reveal the message directly to stdout (or use `-o recovered.txt` to write a file):

```shell
stegacrypt reveal -i carrier.png -k recipient_private.key
```

`inspect` reports **unauthenticated** framing metadata only. Authentication occurs during `reveal` with the private key. Never interpret a successful inspection as proof of authenticity.

A binary-safe interface supports files or piped stdin instead of command-line message text. For sensitive content, prefer `--file` or stdin since shell histories can retain arguments.

```shell
stegacrypt hide -i cover.jpeg -k recipient_public.key -o data.png -f message.bin
stegacrypt reveal -i data.png -k recipient_private.key -o recovered.bin
```

## Architecture

```text
    plaintext          recipient public key
        │                       │
        │           ┌───────────┴────────────┐
        │           │  RSA-OAEP / SHA-256    │
        │           └───────────┬────────────┘
        ▼                       │
    AES-256-GCM ────────────────┤ wrapped key
        │                       │
        └─────────┬─────────────┘
                  ▼
          versioned envelope
                  │
                  ▼
       RGB least-significant bits
                  │          original cover
                  └───────────────┬───────► lossless PNG
                                  ▼
                         atomic publication
```

| Layer | Responsibility |
| :--- | :--- |
| `envelope.py` | Exact-length parsing, recipient fingerprint, authenticated framing, v1 read compatibility |
| `carrier.py` | Bounded decoders, capacity, RGB bit placement, alpha preservation |
| `keys.py` | RSA loading, key identity, protected private keys, no-clobber generation |
| `storage.py` | Bounded reads, input-alias rejection, same-directory atomic output |
| `core.py` | Stable library API, orchestration without terminal dependencies |
| `cli.py` | Binary-safe CLI, JSON reports, meaningful exit codes |

### What is measured

The image stores one bit per RGB channel, excluding the 32-bit size prefix. The envelope adds `43 + RSA modulus bytes + 12 + 16` bytes (header, wrapped key, nonce, authentication tag).

For RSA-3072, the overhead is **455 bytes**. A 1920 × 1080 PNG has room for at most **777,141 plaintext bytes** under this format. The actual limit is reported by `capacity` and is bounded by the image dimensions and project resource limits.

- Image input: PNG, JPEG, BMP or single-frame WebP; up to 64 MiB and 12 million pixels.
- Carrier output/input: RGB or RGBA PNG only; alpha preserved, incidental source metadata not copied.
- Envelope: at most 8 MiB, further limited by carrier capacity.
- Successful file publication is atomic; existing outputs are not replaced unless an explicit `--force` is supplied. Filesystems without hard-link support fail closed for default publication.

## Command surface

| Command | Purpose |
| :--- | :--- |
| `keygen NAME` | Create RSA public/private files (2048, 3072 or 4096-bit) |
| `fingerprint KEY` | Display SHA-256 of the public key's canonical DER encoding |
| `hide -i IMAGE -k KEY -o PNG` | Encrypt text, file bytes or stdin and embed the envelope |
| `reveal -i PNG -k KEY` | Authenticate and extract binary data |
| `capacity IMAGE [-k KEY]` | Calculate exact message capacity; assumes RSA-3072 without a key |
| `inspect PNG` | Parse framing without obtaining or authenticating plaintext |

`encrypt` and `decrypt` are retained CLI aliases. Run `stegacrypt COMMAND --help` for options. `capacity`, `hide`, and `inspect` provide `--json`. Error diagnostics go to stderr; `reveal` to stdout writes the original bytes without adding a newline. Exit status `0` means success, `1` operational failure, `2` invalid CLI usage, and `130` interruption.

For automation, `keygen` and `reveal` accept `--passphrase-env NAME`; pass only the variable's name, not the secret, on the command line. Environment secrets remain visible to sufficiently privileged processes. Prefer interactive passphrase entry for manual use.

## Library API

```python
from stegacrypt import hide, inspect_carrier, measure, reveal

capacity = measure("cover.jpeg", "recipient_public.key")
print(capacity.message_bytes)

hide("cover.jpeg", "recipient_public.key", b"local bytes", "carrier.png")
print(inspect_carrier("carrier.png").authenticated)  # False

message = reveal("carrier.png", "recipient_private.key", passphrase=b"example")
assert message == b"local bytes"
```

## Compatibility

New carriers use **envelope format v2**. Carriers created by stegacrypt 2.x used v1; they remain readable with the original RSA key and original image. New writes always use v2. The historical 1.x application used a different, unauthenticated layout and is not supported. For the precise binary specification, consult [FORMAT.md](docs/FORMAT.md).

## Development

```shell
python -m pip install -e ".[dev]"
ruff check src tests benchmarks
python -m unittest discover -s tests -v
python -m build
```

The CI matrix exercises the minimum and current supported Python versions on Linux, Windows and macOS, plus Python 3.11 and 3.12 on Linux. The suite checks the installed command path, binary preservation, exact capacity, v1 compatibility, wrong-key and tamper rejection, input aliases, no-clobber output, decoder limits and key protection.

To measure the complete library pipeline on your own machine:

```shell
python benchmarks/roundtrip.py --size 1920x1080 --bytes 65536 --runs 3
```

The benchmark uses synthetic local image data, fresh RSA keys, temporary files, and validates each round-trip. It prints timings on the machine that actually runs it rather than publishing unrepeatable claims.

## Security

Read the [threat model](docs/SECURITY.md) before using this project. Encryption protects the message against someone lacking the private key, assuming trustworthy key exchange, vetted primitives and a trusted client. It does not authenticate who created a message, provide forward secrecy, hide file size, prevent steganalysis, or endure recompression. The implementation has not been independently audited. [Current dependency advisory status](docs/SECURITY.md#current-dependency-status) is documented, with no known advisory suppressed.

---

<p align="center">Built by <a href="https://github.com/l0s33r">los33r</a> · <a href="LICENSE">GPL-3.0</a></p>
