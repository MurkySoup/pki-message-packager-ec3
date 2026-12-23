# pki-message-packager-ec3

Improved PQC-Safe ECC PKI Message Packager - ECI3 (X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM)

---

## Description
A command-line utility for hybrid classical + post-quantum asymmetric message and file encryption. It implements the **ECI3** wire format, combining **X25519** (ECDH) with **ML-KEM-768** (FIPS 203 post-quantum KEM), deriving a symmetric key via **HKDF-SHA256**, and encrypting payloads with **AES-256-GCM**.

---

## Features

- **Hybrid Post-Quantum Security:** Combines classical elliptic-curve Diffie-Hellman (`X25519`) with lattice-based post-quantum key encapsulation (`ML-KEM-768`). Both shared secrets are concatenated into the HKDF input keying material so confidentiality holds as long as *either* primitive remains secure.
- **Authenticated Encryption with Associated Data (AEAD):** Uses `AES-256-GCM` with the full canonical `ECI3` header (ephemeral X25519 public key, ML-KEM ciphertext, salt, and nonce) bound as Associated Authenticated Data (AAD).
- **Flexible I/O:** Supports `--message` strings, `--input`/`--output` files, and standard streams (`stdin`/`stdout`).
- **Optional Encoding & Compression:** Supports Base64 transport encoding (`--base64`) and gzip compression/decompression (`--gzip`) with built-in decompression bomb protection.
- **Atomic File Writes & Safe Permissions:** Writes files atomically via sibling temporary files and `os.replace`, enforcing `0o600` permissions on generated private keys.
- **Self-Contained PEM Bundles:** Stores both classical and post-quantum keys in a single concatenated PEM file for both public and private key bundles (order-independent on load).

---

## Requirements

- **Python:** `3.14+`
- **Dependencies:** `cryptography >= 48`

```bash
pip3 install "cryptography>=48"
```

*(Note: Linting configuration noted in the script uses `ruff check pki-message-packager-ecies-pqc.py --extend-select F,B,UP`.)*

---

## Quick Start

### 1. Generate a Hybrid Keypair

```bash
python3 pki-message-packager-ecies-pqc.py keygen \
  --private recipient_private.pem \
  --public recipient_public.pem
```

- `recipient_private.pem` is written with `0600` permissions (unencrypted PKCS#8 PEM bundle containing X25519 + ML-KEM-768 private keys).
- `recipient_public.pem` is written with `0644` permissions (SubjectPublicKeyInfo PEM bundle containing X25519 + ML-KEM-768 public keys).

### 2. Encrypt a Message (Base64 to stdout)

```bash
python3 pki-message-packager-ecies-pqc.py encrypt \
  --key recipient_public.pem \
  --message "Top secret hybrid payload" \
  --base64
```

### 3. Encrypt a File with Compression

```bash
python3 pki-message-packager-ecies-pqc.py encrypt \
  --key recipient_public.pem \
  --input report.pdf \
  --output report.pdf.eci3 \
  --gzip
```

### 4. Decrypt a File

```bash
python3 pki-message-packager-ecies-pqc.py decrypt \
  --key recipient_private.pem \
  --input report.pdf.eci3 \
  --output report.decrypted.pdf \
  --gzip
```

### 5. Pipeline Usage (`stdin` / `stdout`)

```bash
echo "piped secret" | \
  python3 pki-message-packager-ecies-pqc.py encrypt --key recipient_public.pem --base64 | \
  python3 pki-message-packager-ecies-pqc.py decrypt --key recipient_private.pem --base64
```

---

## CLI Reference

### `keygen`
Generate a hybrid X25519 + ML-KEM-768 keypair.

| Argument | Required | Description |
| :--- | :---: | :--- |
| `--private` | Yes | Output path and name for the private key PEM bundle (`0600`). |
| `--public` | Yes | Output path and name for the public key PEM bundle (`0644`). |

### `encrypt`
Encrypt data to a recipient's hybrid public key bundle.

| Argument | Required | Description |
| :--- | :---: | :--- |
| `--key` | Yes | Recipient public key PEM bundle path and name. |
| `--message` | No | UTF-8 string to encrypt. |
| `--input` | No | Input file path and name (defaults to `stdin` if neither `--message` nor `--input` is set). |
| `--output` | No | Output file path and name (defaults to `stdout`). |
| `--base64` | No | Base64-encode the resulting `ECI3` binary package. |
| `--gzip` | No | Gzip-compress plaintext (`compresslevel=9`, `mtime=0`) prior to encryption. |

### `decrypt`
Decrypt an `ECI3` package using a recipient's hybrid private key bundle.

| Argument | Required | Description |
| :--- | :---: | :--- |
| `--key` | Yes | Recipient private key PEM bundle path and name. |
| `--message` | No | Message string to decrypt. |
| `--input` | No | Input file path and name (defaults to `stdin`). |
| `--output` | No | Output file path and name (defaults to `stdout`). |
| `--base64` | No | Strictly validate and decode Base64 input before parsing. |
| `--gzip` | No | Gzip-decompress the plaintext after decryption. |

---

## Cryptographic Design

1. **Key Agreement / Encapsulation:**
   - Generates an ephemeral `X25519` keypair and computes `x25519_secret = ECDH(eph_priv, recipient_x25519_pub)`.
   - Performs `ML-KEM-768` encapsulation against `recipient_mlkem_pub`, yielding `(mlkem_secret, kem_ciphertext)`.
2. **Key Derivation:**
   - Generates a random 16-byte `salt` and 12-byte `nonce`.
   - Concatenates `IKM = x25519_secret || mlkem_secret`.
   - Derives a 32-byte (256-bit) AES key using `HKDF-SHA256` with `info = b"ECI3-X25519-MLKEM768-HKDF-SHA256-AES256GCM"`.
3. **Authenticated Encryption:**
   - Encrypts the payload (optionally gzip-compressed) with `AES-256-GCM` using the derived key, the 12-byte random nonce, and the entire binary header preceding the ciphertext length as `AAD`.

---

## ECI3 Binary Wire Format

All multi-byte integers are unsigned and encoded in **big-endian** byte order:

| Field | Size | Description |
| :--- | :--- | :--- |
| `MAGIC` | 4 bytes | Literal ASCII bytes `b"ECI3"` |
| `x25519_len` | 2 bytes (`>H`) | Length of ephemeral X25519 public key (must be `32`) |
| `x25519_eph_pub` | `x25519_len` bytes | Raw ephemeral X25519 public key |
| `kem_len` | 2 bytes (`>H`) | Length of ML-KEM-768 ciphertext |
| `kem_ciphertext` | `kem_len` bytes | Raw ML-KEM-768 ciphertext |
| `salt_len` | 1 byte (`>B`) | Length of HKDF salt (default `16`) |
| `salt` | `salt_len` bytes | Random HKDF salt |
| `nonce_len` | 1 byte (`>B`) | Length of AES-GCM nonce (must be `12`) |
| `nonce` | `nonce_len` bytes | Random AES-GCM nonce |
| `ct_len` | 8 bytes (`>Q`) | Length of ciphertext + 16-byte GCM authentication tag |
| `ciphertext` | `ct_len` bytes | AES-256-GCM encrypted payload + tag |

> **AAD Scope:** Everything from `MAGIC` through `nonce` is authenticated as Associated Data during AES-GCM encryption and decryption. Any trailing bytes after `ciphertext` are rejected by the parser.

---

# Security Properties

ECI3 is designed to provide:
- Confidentiality: AES-256-GCM protects the plaintext from an attacker who does not possess the recipient's private key.
- Ciphertext integrity: AES-GCM authenticates both the encrypted data and the ECI3 header.
- Classical security: X25519 provides strong conventional elliptic-curve security.
- Post-quantum protection: ML-KEM-768 provides the post-quantum KEM component. A future quantum attacker capable of breaking X25519 does not automatically obtain the ML-KEM shared secret.
- Domain separation: The KDF explicitly identifies the ECI3 hybrid construction and cryptographic suite.
- Algorithm identification The protocol version and cryptographic-suite identifier are included in both key containers and encrypted packages.

---

# What ECI3 Does Not Provide

ECI3 provides **recipient encryption**, not sender authentication.

Successful decryption establishes that the package was encrypted under the corresponding recipient public key, but it does not establish who created the package.

For applications requiring authenticated senders, a separate digital-signature mechanism should be added.

A suitable future design could use a PQ signature such as ML-DSA.

Do not attempt to construct a signature scheme from the ECI3 KEM primitives.

---

# Key Security

The private-key file contains sufficient material to decrypt ECI3 packages encrypted to that key. Protect private keys accordingly.

Recommended permissions on Unix-like systems:

```bash
chmod 600 recipient.eci3.private
chmod 644 recipient.eci3.public
```

The program attempts to set the private-key file to mode `0600` when generating it.

Do not:

* commit private keys to Git
* place private keys in public repositories
* transmit private keys through untrusted channels
* reuse private keys across unrelated security domains without a deliberate key-management policy

If a private key is compromised, assume that all ECI3 packages encrypted to that key can potentially be decrypted.

---

# Key Rotation

ECI3 does not provide a key-management or certificate-management system.

Applications using ECI3 should establish their own policies for:

* key generation
* key distribution
* key rotation
* key expiration
* revocation
* backup
* destruction
* recovery

A recipient public key should have an externally managed identity and lifecycle.

---

## Operational Notes & Security Considerations

- **Memory Buffering:** Payloads are buffered in memory. The utility enforces a hard guard ceiling of **1 GiB** (`MAX_PAYLOAD_BYTES = 1024^3` bytes) for input files, ciphertext lengths, and gzip decompression output.
- **Unencrypted Private Keys:** Generated private key bundles are serialized with `NoEncryption()` (no passphrase protection). Protect private key files at rest using OS permissions (`0600` is applied automatically), disk encryption, or a secrets manager.
- **Compression Side-Channels:** Only use `--gzip` when appropriate; combining compression with encryption can expose length information in interactive/chosen-plaintext scenarios (e.g., CRIME/BREACH-style attacks).
- **Error Handling:** All cryptographic, format, and I/O errors raise `PKIError` and exit with status code `1` after printing a concise message to `stderr`.
- **AES-GCM Nonce Uniqueness:** This implementation generates a random 96-bit nonce for every package. Nonce reuse with the same AES key would be dangerous. Because each package uses fresh ephemeral X25519 and ML-KEM secrets, the resulting AES key is also fresh, providing an additional layer of protection against nonce collisions. Nevertheless, nonce uniqueness remains a protocol requirement and must not be deliberately violated. Do not modify the implementation to use a fixed nonce.
- **Forward Secrecy:** ECI3 uses an ephemeral X25519 key for each encryption operation. However, the long-term recipient ML-KEM private key remains necessary for ML-KEM decapsulation. The resulting construction should not automatically be assumed to provide every formal form of forward secrecy associated with interactive protocols such as TLS.
- **Authentication:** AES-GCM provides ciphertext authentication but not sender identity. An attacker cannot modify a valid package without detection, but an attacker may be able to construct a new valid package for a recipient if they possess the recipient's public key. This is normal public-key encryption behavior. If sender identity matters, use an authenticated signature layer.

---

# Security Status

This project should currently be regarded as **experimental security software**.

Although it uses established cryptographic primitives, the composition and binary protocol are application-specific.

The security of ECI3 depends on:

1. The security of X25519.
2. The security of ML-KEM-768.
3. The security of HKDF-SHA256.
4. The security of AES-256-GCM.
5. Correct implementation of the protocol.
6. Correct key management.
7. Correct randomness.
8. Correct handling of private keys.

Use of a well-established primitive does not automatically make a newly designed protocol equivalent to a standardized protocol.

For high-assurance applications, have the protocol and implementation independently reviewed before deployment.

---

# Randomness

ECI3 relies on the operating system's cryptographically secure random source through Python's `os.urandom()` and the `cryptography` library's key-generation routines.

Random values include:

* ephemeral X25519 private keys
* HKDF salts
* AES-GCM nonces

Do not replace these mechanisms with:

```python
random
```

or another non-cryptographic PRNG.

---

# Threat Model

ECI3 is intended to protect data against an attacker who can obtain:

* the recipient public key
* the ECI3 ciphertext
* the complete ECI3 package header
* arbitrary numbers of other ECI3 ciphertexts for the same public key

The attacker is assumed not to possess the recipient's private key.

The design also considers a **harvest-now/decrypt-later** adversary who records encrypted material today and attempts to decrypt it after practical quantum computing becomes available: this hybrid design is intended to prevent compromise of X25519 alone from being sufficient to recover the AES key.

---

# Backward Compatibility

This applicaiton provide no backwards compatability for ECI1 or ECI2 formats. This is a deliberate design choice.

---

# License

This tool is released under the Apache 2.0 license. See the LICENSE file in this repo for details.

---

# Disclaimer

This software is provided for research, development, and security-engineering purposes.

No guarantee is made that the implementation is suitable for any particular security-sensitive application.

Cryptographic software should undergo appropriate independent review, testing, and threat modeling before being used to protect high-value or safety-critical information.

---

# Built With

* [Python](https://www.python.org) designed by Guido van Rossum

---

## Author

**Rick Pelletier**
