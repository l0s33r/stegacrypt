# stegacrypt 3.0.0

Authenticated v2 envelopes in lossless PNG carriers, v1 read compatibility, strict bounds, atomic no-clobber output, binary-safe CLI and experimental threat model.

**Install:** Python 3.10+, `python -m pip install stegacrypt-3.0.0-py3-none-any.whl`. The declared cryptography and Pillow dependencies are resolved separately by pip.

This is an experimental educational tool, not an audited security product or anonymous/covert communication system. Plain LSB embedding is detectable; image recompression destroys data. The unresolved Pillow advisory and scope limitations are documented in [docs/SECURITY.md](https://github.com/l0s33r/stegacrypt/blob/v3.0.0/docs/SECURITY.md).

Assets are a universal Python wheel, source distribution and SHA-256 checksums. Before publication the exact packages are independently verified and clean-installed on Linux and Windows (Python 3.10 and 3.13) and macOS (Python 3.10). The separate source CI retains its complete platform/version matrix. Checksums are not publisher signatures; these are not standalone native binaries.
