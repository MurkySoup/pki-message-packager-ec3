#!/usr/bin/env python3
# Linter: ruff check pki-message-packager-ecies-pqc.py --extend-select F,B,UP


"""
PKI hybrid message packaging utility using X25519 + ML-KEM-768 + HKDF + AES-256-GCM.

Protocol: ECI3

Combines classical ECDH (X25519) with post-quantum key encapsulation
(ML-KEM-768, FIPS 203), derives a symmetric key via HKDF-SHA256, and encrypts
payloads with AES-256-GCM using authenticated header metadata as AAD.

Note: Payloads are buffered in memory; keep messages/files to 1 GiB or less
unless host memory is sized accordingly.

Requires Python 3.14+ and cryptography>=48.
"""


from __future__ import annotations
import argparse
import base64
import gzip
import io
import os
import re
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
import zlib
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MAGIC = b"ECI3"
SALT_SIZE = 16
NONCE_SIZE = 12
AES_KEY_SIZE = 32
X25519_PUBLIC_KEY_SIZE = 32
MAX_PAYLOAD_BYTES = 1024 * 1024 * 1024  # 1 GiB advisory/guard ceiling
HKDF_INFO = b"ECI3-X25519-MLKEM768-HKDF-SHA256-AES256GCM"

_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
    re.DOTALL,
)


class PKIError(Exception):
    """Base exception for hybrid PKI packaging and parsing errors."""


@dataclass(frozen=True, slots=True)
class HybridPublicKey:
    """Recipient public key bundle containing X25519 and ML-KEM-768 keys."""

    x25519_key: x25519.X25519PublicKey
    mlkem_key: mlkem.MLKEM768PublicKey


@dataclass(frozen=True, slots=True)
class HybridPrivateKey:
    """Recipient private key bundle containing X25519 and ML-KEM-768 keys."""

    x25519_key: x25519.X25519PrivateKey
    mlkem_key: mlkem.MLKEM768PrivateKey

    def public_key(self) -> HybridPublicKey:
        """Derive the corresponding hybrid public key bundle."""
        return HybridPublicKey(
            x25519_key=self.x25519_key.public_key(),
            mlkem_key=self.mlkem_key.public_key(),
        )


@dataclass(frozen=True, slots=True)
class _PackageParts:
    """Parsed wire components of an ECI3 package."""

    x25519_eph_pub: bytes
    kem_ciphertext: bytes
    salt: bytes
    nonce: bytes
    ciphertext: bytes


# ---------------------------------------------------------------------------
# File & PEM Helpers
# ---------------------------------------------------------------------------


def _split_pem_blocks(pem_data: bytes) -> list[bytes]:
    """Extract individual PEM blocks from a byte sequence."""
    blocks = _PEM_BLOCK_RE.findall(pem_data)

    if not blocks:
        raise PKIError("No valid PEM blocks found in key data")

    return blocks


def _write_file_atomic(target: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Write bytes atomically to target path using a sibling temporary file."""
    parent = target.parent if target.parent != Path("") else Path(".")
    parent.mkdir(parents=True, exist_ok=True)

    tmp_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            os.fchmod(tmp_file.fileno(), mode)
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise PKIError(f"Failed to write file '{target}': {exc}") from exc


# ---------------------------------------------------------------------------
# Key Management
# ---------------------------------------------------------------------------


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate hybrid X25519 + ML-KEM-768 keypair in concatenated PEM format."""
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    kem_priv = mlkem.MLKEM768PrivateKey.generate()
    kem_pub = kem_priv.public_key()

    x_priv_pem = x_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    kem_priv_pem = kem_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    x_pub_pem = x_pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kem_pub_pem = kem_pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_bundle = b"".join((x_priv_pem, kem_priv_pem))
    public_bundle = b"".join((x_pub_pem, kem_pub_pem))

    return private_bundle, public_bundle


def load_public_key(path: Path) -> HybridPublicKey:
    """Load hybrid X25519 + ML-KEM-768 public key bundle from a PEM file."""
    try:
        raw_pem = path.read_bytes()
    except OSError as exc:
        raise PKIError(f"Unable to read public key '{path}': {exc}") from exc

    blocks = _split_pem_blocks(raw_pem)
    if len(blocks) != 2:
        raise PKIError(
            f"Expected 2 PEM public key blocks (X25519 and ML-KEM-768), got {len(blocks)}"
        )

    try:
        key_0 = serialization.load_pem_public_key(blocks[0])
        key_1 = serialization.load_pem_public_key(blocks[1])
    except ValueError as exc:
        raise PKIError(f"Invalid PEM public key encoding: {exc}") from exc

    if isinstance(key_0, x25519.X25519PublicKey) and isinstance(
        key_1, mlkem.MLKEM768PublicKey
    ):
        return HybridPublicKey(x25519_key=key_0, mlkem_key=key_1)
    if isinstance(key_1, x25519.X25519PublicKey) and isinstance(
        key_0, mlkem.MLKEM768PublicKey
    ):
        return HybridPublicKey(x25519_key=key_1, mlkem_key=key_0)

    raise PKIError("Public key bundle must contain one X25519 and one ML-KEM-768 key")


def load_private_key(path: Path) -> HybridPrivateKey:
    """Load hybrid X25519 + ML-KEM-768 private key bundle from a PEM file."""
    try:
        raw_pem = path.read_bytes()
    except OSError as exc:
        raise PKIError(f"Unable to read private key '{path}': {exc}") from exc

    blocks = _split_pem_blocks(raw_pem)
    if len(blocks) != 2:
        raise PKIError(
            f"Expected 2 PEM private key blocks (X25519 and ML-KEM-768), got {len(blocks)}"
        )

    try:
        key_0 = serialization.load_pem_private_key(blocks[0], password=None)
        key_1 = serialization.load_pem_private_key(blocks[1], password=None)
    except (ValueError, TypeError) as exc:
        raise PKIError(f"Invalid PEM private key encoding: {exc}") from exc

    if isinstance(key_0, x25519.X25519PrivateKey) and isinstance(
        key_1, mlkem.MLKEM768PrivateKey
    ):
        return HybridPrivateKey(x25519_key=key_0, mlkem_key=key_1)
    if isinstance(key_1, x25519.X25519PrivateKey) and isinstance(
        key_0, mlkem.MLKEM768PrivateKey
    ):
        return HybridPrivateKey(x25519_key=key_1, mlkem_key=key_0)

    raise PKIError("Private key bundle must contain one X25519 and one ML-KEM-768 key")


# ---------------------------------------------------------------------------
# Cryptographic Core
# ---------------------------------------------------------------------------


def derive_hybrid_key(
    x25519_secret: bytes,
    mlkem_secret: bytes,
    salt: bytes,
) -> bytes:
    """Derive a 256-bit AES key from combined X25519 and ML-KEM shared secrets."""
    if not x25519_secret or not mlkem_secret:
        raise PKIError("Shared secrets must be non-empty")

    combined_ikm = x25519_secret + mlkem_secret
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        info=HKDF_INFO,
    )

    return hkdf.derive(combined_ikm)


def _gzip_compress(data: bytes) -> bytes:
    """Compress data using the gzip format."""
    try:
        return gzip.compress(data, compresslevel=9, mtime=0)
    except (OSError, zlib.error) as exc:
        raise PKIError(f"Unable to gzip-compress input: {exc}") from exc


def _gzip_decompress(data: bytes) -> bytes:
    """Decompress gzip data without allowing output to exceed the payload limit."""
    output = bytearray()

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
            while chunk := stream.read(64 * 1024):
                if len(output) + len(chunk) > MAX_PAYLOAD_BYTES:
                    raise PKIError(
                        "Decompressed message exceeds maximum allowed "
                        f"({MAX_PAYLOAD_BYTES} bytes)"
                    )
                output.extend(chunk)
    except PKIError:
        raise
    except (gzip.BadGzipFile, EOFError, OSError, zlib.error) as exc:
        raise PKIError(f"Invalid or corrupt gzip data: {exc}") from exc

    return bytes(output)


def encrypt_message(public_key: HybridPublicKey, message: bytes) -> bytes:
    """Encrypt message using hybrid X25519 + ML-KEM-768 + HKDF + AES-256-GCM."""
    if len(message) > MAX_PAYLOAD_BYTES:
        raise PKIError(
            f"Message size ({len(message)} bytes) exceeds maximum allowed ({MAX_PAYLOAD_BYTES} bytes)"
        )

    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key()
    x25519_secret = ephemeral_private.exchange(public_key.x25519_key)

    mlkem_secret, kem_ciphertext = public_key.mlkem_key.encapsulate()

    eph_bytes = ephemeral_public.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    aes_key = derive_hybrid_key(x25519_secret, mlkem_secret, salt)
    aad = _build_aad(eph_bytes, kem_ciphertext, salt, nonce)
    ciphertext = AESGCM(aes_key).encrypt(nonce, message, aad)

    parts = _PackageParts(
        x25519_eph_pub=eph_bytes,
        kem_ciphertext=kem_ciphertext,
        salt=salt,
        nonce=nonce,
        ciphertext=ciphertext,
    )

    return _pack(parts)


def decrypt_message(private_key: HybridPrivateKey, package: bytes) -> bytes:
    """Decrypt an ECI3 hybrid package and verify authenticated integrity."""
    parts = _unpack(package)

    try:
        ephemeral_public = x25519.X25519PublicKey.from_public_bytes(parts.x25519_eph_pub)
        x25519_secret = private_key.x25519_key.exchange(ephemeral_public)
        mlkem_secret = private_key.mlkem_key.decapsulate(parts.kem_ciphertext)
    except (ValueError, TypeError) as exc:
        raise PKIError(f"Key encapsulation/exchange failure: {exc}") from exc

    aes_key = derive_hybrid_key(x25519_secret, mlkem_secret, parts.salt)
    aad = _build_aad(
        parts.x25519_eph_pub,
        parts.kem_ciphertext,
        parts.salt,
        parts.nonce,
    )

    try:
        return AESGCM(aes_key).decrypt(parts.nonce, parts.ciphertext, aad)
    except InvalidTag as exc:
        raise PKIError("Package authentication failed or key does not match") from exc


# ---------------------------------------------------------------------------
# Binary Format (ECI3)
# ---------------------------------------------------------------------------


def _build_aad(
    x25519_eph_pub: bytes,
    kem_ciphertext: bytes,
    salt: bytes,
    nonce: bytes,
) -> bytes:
    """Construct canonical Associated Authenticated Data covering header parameters."""
    return b"".join(
        (
            MAGIC,
            struct.pack(">H", len(x25519_eph_pub)),
            x25519_eph_pub,
            struct.pack(">H", len(kem_ciphertext)),
            kem_ciphertext,
            struct.pack(">B", len(salt)),
            salt,
            struct.pack(">B", len(nonce)),
            nonce,
        )
    )


def _pack(parts: _PackageParts) -> bytes:
    """Serialize an ECI3 package into wire bytes."""
    header_and_kem = _build_aad(
        parts.x25519_eph_pub,
        parts.kem_ciphertext,
        parts.salt,
        parts.nonce,
    )
    return b"".join(
        (
            header_and_kem,
            struct.pack(">Q", len(parts.ciphertext)),
            parts.ciphertext,
        )
    )


def _unpack(data: bytes) -> _PackageParts:
    """Deserialize and validate an ECI3 binary package."""
    min_len = len(MAGIC) + 2 + 2 + 1 + 1 + 8

    if len(data) < min_len or not data.startswith(MAGIC):
        raise PKIError("Invalid or truncated ECI3 package header")

    offset = len(MAGIC)

    x_len = struct.unpack(">H", data[offset : offset + 2])[0]
    offset += 2

    if x_len != X25519_PUBLIC_KEY_SIZE or offset + x_len > len(data):
        raise PKIError("Invalid X25519 ephemeral public key length in package")
    x25519_eph_pub = data[offset : offset + x_len]
    offset += x_len

    kem_len = struct.unpack(">H", data[offset : offset + 2])[0]
    offset += 2

    if kem_len == 0 or offset + kem_len > len(data):
        raise PKIError("Invalid ML-KEM ciphertext length in package")
    kem_ciphertext = data[offset : offset + kem_len]
    offset += kem_len

    if offset >= len(data):
        raise PKIError("Truncated package before salt length")
    salt_len = data[offset]
    offset += 1

    if salt_len == 0 or offset + salt_len > len(data):
        raise PKIError("Invalid salt length in package")
    salt = data[offset : offset + salt_len]
    offset += salt_len

    if offset >= len(data):
        raise PKIError("Truncated package before nonce length")
    nonce_len = data[offset]
    offset += 1

    if nonce_len != NONCE_SIZE or offset + nonce_len > len(data):
        raise PKIError("Invalid nonce length in package")
    nonce = data[offset : offset + nonce_len]
    offset += nonce_len

    if offset + 8 > len(data):
        raise PKIError("Truncated package before ciphertext length")
    ct_len = struct.unpack(">Q", data[offset : offset + 8])[0]
    offset += 8

    if ct_len > MAX_PAYLOAD_BYTES:
        raise PKIError(
            f"Declared ciphertext length ({ct_len}) exceeds maximum ({MAX_PAYLOAD_BYTES})"
        )
    if offset + ct_len != len(data):
        raise PKIError("Package ciphertext length mismatch or trailing bytes present")

    ciphertext = data[offset : offset + ct_len]

    return _PackageParts(
        x25519_eph_pub=x25519_eph_pub,
        kem_ciphertext=kem_ciphertext,
        salt=salt,
        nonce=nonce,
        ciphertext=ciphertext,
    )


# ---------------------------------------------------------------------------
# CLI Helpers & Commands
# ---------------------------------------------------------------------------


def _read_input_bytes(args: argparse.Namespace) -> bytes:
    """Read raw input bytes from --message, --input file, or stdin."""
    if args.message is not None:
        return args.message.encode("utf-8")

    if args.input is not None:
        input_path = Path(args.input)

        try:
            size = input_path.stat().st_size
            if size > MAX_PAYLOAD_BYTES:
                raise PKIError(
                    f"Input file '{input_path}' ({size} bytes) exceeds maximum ({MAX_PAYLOAD_BYTES} bytes)"
                )
            return input_path.read_bytes()
        except OSError as exc:
            raise PKIError(f"Unable to read input file '{input_path}': {exc}") from exc

    try:
        return sys.stdin.buffer.read()
    except OSError as exc:
        raise PKIError(f"Unable to read from stdin: {exc}") from exc


def _write_output_bytes(data: bytes, args: argparse.Namespace, *, mode: int = 0o644) -> None:
    """Write output bytes to --output file or stdout."""
    if args.output is not None:
        _write_file_atomic(Path(args.output), data, mode=mode)
        return

    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except OSError as exc:
        raise PKIError(f"Unable to write to stdout: {exc}") from exc


def cmd_keygen(args: argparse.Namespace) -> None:
    """Generate and save hybrid X25519 + ML-KEM-768 keypair files."""
    private_pem, public_pem = generate_keypair()
    _write_file_atomic(Path(args.private), private_pem, mode=0o600)
    _write_file_atomic(Path(args.public), public_pem, mode=0o644)


def cmd_encrypt(args: argparse.Namespace) -> None:
    """Encrypt input data to a recipient's hybrid public key."""
    public_key = load_public_key(Path(args.key))
    plaintext = _read_input_bytes(args)
    if args.gzip:
        plaintext = _gzip_compress(plaintext)

    package = encrypt_message(public_key, plaintext)

    if args.base64:
        package = base64.b64encode(package)

    _write_output_bytes(package, args)


def cmd_decrypt(args: argparse.Namespace) -> None:
    """Decrypt an ECI3 package using a recipient's hybrid private key."""
    private_key = load_private_key(Path(args.key))
    raw_package = _read_input_bytes(args)

    if args.base64:
        try:
            package = base64.b64decode(raw_package, validate=True)
        except ValueError as exc:
            raise PKIError(f"Invalid base64 input: {exc}") from exc
    else:
        package = raw_package

    plaintext = decrypt_message(private_key, package)
    if args.gzip:
        plaintext = _gzip_decompress(plaintext)

    _write_output_bytes(plaintext, args)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Hybrid PQC/ECC PKI Message Packager (X25519 + ML-KEM-768 + AES-256-GCM)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="generate hybrid X25519 + ML-KEM-768 keypair")
    p_keygen.add_argument("--private", required=True, help="private key bundle filename")
    p_keygen.add_argument("--public", required=True, help="public key bundle filename")
    p_keygen.set_defaults(func=cmd_keygen)

    p_enc = sub.add_parser("encrypt", help="encrypt message")
    p_enc.add_argument("--key", required=True, help="recipient public key bundle filename")
    p_enc.add_argument("--message", help="UTF-8 message string to encrypt")
    p_enc.add_argument("--input", help="input file name")
    p_enc.add_argument("--output", help="output filename")
    p_enc.add_argument("--base64", action="store_true", help="base64-encode output")
    p_enc.add_argument(
        "--gzip",
        action="store_true",
        help="gzip-compress input before encryption",
    )
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="decrypt message")
    p_dec.add_argument("--key", required=True, help="recipient private key bundle filename")
    p_dec.add_argument("--message", help="message string to decrypt")
    p_dec.add_argument("--input", help="input filename")
    p_dec.add_argument("--output", help="output filename")
    p_dec.add_argument("--base64", action="store_true", help="decode base64 input")
    p_dec.add_argument(
        "--gzip",
        action="store_true",
        help="decompress decrypted plaintext (use for packages created with encrypt --gzip)",
    )
    p_dec.set_defaults(func=cmd_decrypt)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for CLI execution."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        args.func(args)
    except PKIError as exc:
        print(f"Error: {exc}", file=sys.stderr)

        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# end of script
