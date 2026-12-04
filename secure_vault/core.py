"""Core cryptography, streaming, shredding, batch, format, and benchmark engine."""

import base64
from dataclasses import dataclass, field
import hashlib
import io
import os
from pathlib import Path
import struct
import tempfile
import time
import tracemalloc
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# --- Constants ---
DEFAULT_SALT_SIZE: int = 16
KEY_LENGTH: int = 32
DEFAULT_SCRYPT_N: int = 16384
DEFAULT_SCRYPT_R: int = 8
DEFAULT_SCRYPT_P: int = 1
DEFAULT_ITERATIONS: int = 600_000

MAGIC_HEADER_V1: bytes = b"SVLT01"
MAGIC_HEADER_V2: bytes = b"SVLT02"
MAGIC_HEADER: bytes = MAGIC_HEADER_V1
ALL_MAGIC_HEADERS = (MAGIC_HEADER_V1, MAGIC_HEADER_V2)
HEADER_SIZE: int = len(MAGIC_HEADER_V1) + DEFAULT_SALT_SIZE
MIN_FERNET_TOKEN_LENGTH: int = 57

DEFAULT_CHUNK_SIZE: int = 1024 * 1024
BASE_NONCE_SIZE: int = 8
HEADER_V2_SIZE: int = len(MAGIC_HEADER_V2) + DEFAULT_SALT_SIZE + BASE_NONCE_SIZE + 4
FRAME_HEADER_FORMAT: str = ">IBI"
FRAME_HEADER_SIZE: int = struct.calcsize(FRAME_HEADER_FORMAT)

MAGIC_SIGNATURES: Dict[str, Tuple[bytes, ...]] = {
    "pdf": (b"%PDF-",),
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpeg": (b"\xff\xd8\xff",),
    "bmp": (b"BM",),
    "gif": (b"GIF87a", b"GIF89a"),
    "webp": (b"RIFF",),
    "zip": (b"PK\x03\x04", b"PK\x05\x06"),
}


# --- Exceptions ---
class VaultError(Exception):
    """Base exception for SecureVault errors."""


class DecryptionError(VaultError):
    """Raised when decryption or authentication fails."""


class CorruptedFileError(DecryptionError):
    """Raised when container headers or frame structures are invalid."""


class FileHandlingError(VaultError):
    """Raised when file I/O or shredding fails."""


# --- General & Format Utilities ---
def get_app_info() -> Dict[str, Any]:
    return {
        "app_name": "SecureVault",
        "version": "1.0.0",
        "phase": "Aug - Dec (Complete AES-256-GCM Vault)",
        "status": "fully_operational",
        "cipher": "AES-256-GCM (1MB Chunked Streaming)",
        "kdf": "scrypt (N=16384, r=8, p=1)",
    }


def format_size(num_bytes: int) -> str:
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(val) < 1024.0:
            return f"{val:3.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TB"


def is_vault_file(file_path: Union[str, Path]) -> bool:
    path = Path(file_path)
    if not path.is_file():
        return False
    try:
        with open(path, "rb") as f:
            return f.read(6) in ALL_MAGIC_HEADERS
    except (IOError, OSError):
        return False


def detect_file_type(file_path_or_bytes: Union[str, Path, bytes]) -> str:
    if isinstance(file_path_or_bytes, (bytes, bytearray)):
        header = bytes(file_path_or_bytes[:16])
    else:
        path = Path(file_path_or_bytes)
        if not path.is_file():
            return "unknown"
        try:
            with open(path, "rb") as f:
                header = f.read(16)
        except (IOError, OSError):
            return "unreadable"

    for fmt, sigs in MAGIC_SIGNATURES.items():
        if any(header.startswith(sig) for sig in sigs):
            if fmt == "webp" and len(header) >= 12 and header[8:12] != b"WEBP":
                continue
            return fmt
    try:
        header.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def compute_sha256(file_path_or_bytes: Union[str, Path, bytes]) -> str:
    hasher = hashlib.sha256()
    if isinstance(file_path_or_bytes, (bytes, bytearray)):
        hasher.update(file_path_or_bytes)
    else:
        with open(Path(file_path_or_bytes), "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
    return hasher.hexdigest()


def verify_file_integrity(source_path: Union[str, Path], restored_path: Union[str, Path]) -> bool:
    src, res = Path(source_path), Path(restored_path)
    if not src.is_file() or not res.is_file() or src.stat().st_size != res.stat().st_size:
        return False
    return compute_sha256(src) == compute_sha256(res)


# --- Key Derivation ---
def _validate_kdf_inputs(password: Union[str, bytes], salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password cannot be empty.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")
    return password.encode("utf-8") if isinstance(password, str) else bytes(password)


def generate_salt(length: int = DEFAULT_SALT_SIZE) -> bytes:
    if length < 16:
        raise ValueError("Salt length must be at least 16 bytes (128 bits).")
    return os.urandom(length)


def derive_key_scrypt(
    password: Union[str, bytes],
    salt: bytes,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
    length: int = KEY_LENGTH,
) -> bytes:
    pwd = _validate_kdf_inputs(password, salt)
    return Scrypt(salt=bytes(salt), length=length, n=n, r=r, p=p).derive(pwd)


def derive_key_pbkdf2(
    password: Union[str, bytes],
    salt: bytes,
    iterations: int = DEFAULT_ITERATIONS,
    length: int = KEY_LENGTH,
) -> bytes:
    pwd = _validate_kdf_inputs(password, salt)
    if iterations < 100_000:
        raise ValueError("Iteration count must be at least 100,000 for security.")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=length, salt=bytes(salt), iterations=iterations
    ).derive(pwd)


def derive_key(password: Union[str, bytes], salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    return base64.urlsafe_b64encode(
        derive_key_pbkdf2(password, salt, iterations=iterations, length=KEY_LENGTH)
    )


# --- DoD 5220.22-M File Shredder ---
def _sync_fd(f, fd: int) -> None:
    f.flush()
    try:
        os.fsync(fd)
    except (AttributeError, OSError):
        pass


def secure_shred(file_path: Union[str, Path], passes: int = 3) -> bool:
    path = Path(file_path).resolve()
    if not path.is_file():
        raise FileHandlingError(f"Target file for shredding does not exist: {path}")

    file_size = path.stat().st_size
    try:
        if file_size > 0:
            with open(path, "r+b") as f:
                fd = f.fileno()
                for pass_num in range(1, max(1, passes) + 1):
                    f.seek(0)
                    rem, is_zero = file_size, pass_num % 2 == 0
                    while rem > 0:
                        n = min(rem, 65536)
                        f.write(b"\x00" * n if is_zero else os.urandom(n))
                        rem -= n
                    _sync_fd(f, fd)
                f.seek(0)
                f.truncate(0)
                _sync_fd(f, fd)

        temp_name = path.with_name(f".shred_{uuid.uuid4().hex}.tmp")
        try:
            path.rename(temp_name)
            path = temp_name
        except OSError:
            pass
        os.remove(path)
        return True
    except (IOError, OSError) as exc:
        raise FileHandlingError(f"Failed to securely shred file {path}: {exc}") from exc


# --- Streaming AES-256-GCM Engine ---
def _chunk_nonce(base_nonce: bytes, idx: int) -> bytes:
    return base_nonce + struct.pack(">I", idx)


def _chunk_aad(idx: int, is_last: int) -> bytes:
    return MAGIC_HEADER_V2 + struct.pack(">IB", idx, is_last)


def encrypt_stream(
    in_stream,
    out_stream,
    password: Union[str, bytes],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: Optional[Callable[[int, int], None]] = None,
    total_bytes: int = 0,
) -> int:
    salt, base_nonce = generate_salt(DEFAULT_SALT_SIZE), os.urandom(BASE_NONCE_SIZE)
    aesgcm = AESGCM(derive_key_scrypt(password=password, salt=salt))

    header = MAGIC_HEADER_V2 + salt + base_nonce + struct.pack(">I", chunk_size)
    out_stream.write(header)
    bytes_written, chunk_idx, bytes_done = len(header), 0, 0

    chunk = in_stream.read(chunk_size)
    while True:
        nxt = in_stream.read(chunk_size) if chunk else b""
        is_last = 1 if not nxt else 0
        ct = aesgcm.encrypt(_chunk_nonce(base_nonce, chunk_idx), chunk, _chunk_aad(chunk_idx, is_last))
        frame = struct.pack(FRAME_HEADER_FORMAT, chunk_idx, is_last, len(ct)) + ct
        out_stream.write(frame)

        bytes_written += len(frame)
        bytes_done += len(chunk)
        if progress_callback:
            progress_callback(bytes_done, total_bytes)
        if is_last:
            return bytes_written
        chunk_idx += 1
        chunk = nxt


def decrypt_stream(
    in_stream,
    out_stream,
    password: Union[str, bytes],
    progress_callback: Optional[Callable[[int, int], None]] = None,
    total_input_bytes: int = 0,
) -> int:
    header = in_stream.read(HEADER_V2_SIZE)
    if len(header) < HEADER_V2_SIZE:
        raise CorruptedFileError("File too short to be a valid SecureVault V2 container.")
    if not header.startswith(MAGIC_HEADER_V2):
        raise CorruptedFileError("Missing or unrecognized SecureVault V2 header signature.")

    s_start = len(MAGIC_HEADER_V2)
    salt = header[s_start : s_start + DEFAULT_SALT_SIZE]
    base_nonce = header[s_start + DEFAULT_SALT_SIZE : s_start + DEFAULT_SALT_SIZE + BASE_NONCE_SIZE]
    aesgcm = AESGCM(derive_key_scrypt(password=password, salt=salt))

    expected_idx, total_out, consumed = 0, 0, HEADER_V2_SIZE
    while True:
        frame = in_stream.read(FRAME_HEADER_SIZE)
        if not frame:
            raise CorruptedFileError("Unexpected EOF: container truncated before final chunk.")
        if len(frame) < FRAME_HEADER_SIZE:
            raise CorruptedFileError("Truncated chunk frame header.")

        idx, is_last, payload_len = struct.unpack(FRAME_HEADER_FORMAT, frame)
        consumed += FRAME_HEADER_SIZE
        if idx != expected_idx:
            raise CorruptedFileError(f"Chunk ordering violation: expected {expected_idx}, got {idx}.")

        ct = in_stream.read(payload_len)
        if len(ct) != payload_len:
            raise CorruptedFileError(f"Truncated chunk {idx}: expected {payload_len} bytes.")
        consumed += payload_len

        try:
            pt = aesgcm.decrypt(_chunk_nonce(base_nonce, idx), ct, _chunk_aad(idx, is_last))
        except InvalidTag as exc:
            raise DecryptionError(
                "Decryption failed: authentication tag mismatch, incorrect password, or corrupted data."
            ) from exc

        out_stream.write(pt)
        total_out += len(pt)
        if progress_callback:
            progress_callback(consumed, total_input_bytes)
        if is_last:
            return total_out
        expected_idx += 1


# --- Unified Byte & File Encryption API ---
def encrypt_bytes(data: bytes, password: Union[str, bytes], version: str = "v1") -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("Data to encrypt must be bytes or bytearray.")
    if not password:
        raise ValueError("Encryption password cannot be empty.")
    if version == "v2":
        out = io.BytesIO()
        encrypt_stream(io.BytesIO(bytes(data)), out, password=password, total_bytes=len(data))
        return out.getvalue()
    salt = generate_salt(DEFAULT_SALT_SIZE)
    return MAGIC_HEADER_V1 + salt + Fernet(derive_key(password=password, salt=salt)).encrypt(bytes(data))


def decrypt_bytes(payload: bytes, password: Union[str, bytes]) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("Payload to decrypt must be bytes or bytearray.")
    if not password:
        raise ValueError("Decryption password cannot be empty.")
    if len(payload) < 6:
        raise CorruptedFileError("File is corrupted or too short to be a valid vault container.")

    magic = payload[:6]
    if magic == MAGIC_HEADER_V2:
        out = io.BytesIO()
        decrypt_stream(io.BytesIO(bytes(payload)), out, password=password, total_input_bytes=len(payload))
        return out.getvalue()
    if magic == MAGIC_HEADER_V1:
        if len(payload) < HEADER_SIZE + MIN_FERNET_TOKEN_LENGTH:
            raise CorruptedFileError("File is corrupted or too short to be a valid vault container.")
        try:
            return Fernet(derive_key(password=password, salt=payload[6:HEADER_SIZE])).decrypt(payload[HEADER_SIZE:])
        except InvalidToken as exc:
            raise DecryptionError("Decryption failed: incorrect password or corrupted/tampered data.") from exc
    raise CorruptedFileError("Unrecognized file format: missing SecureVault container header.")


def _validate_file(path: Union[str, Path], password: Union[str, bytes], msg: str) -> Path:
    resolved = Path(path).resolve()
    if not resolved.is_file():
        raise FileHandlingError(f"{msg}: {resolved}")
    if not password:
        raise ValueError("Password cannot be empty.")
    return resolved


def _rm_quiet(path: Path) -> None:
    if path.exists():
        try:
            path.unlink()
        except OSError:
            pass


def encrypt_file(
    input_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    password: Union[str, bytes] = "",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    shred: bool = False,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> Path:
    in_file = _validate_file(input_path, password, "Input file not found")
    out_file = in_file.with_name(in_file.name + ".vault") if output_path is None else Path(output_path).resolve()
    tmp = out_file.with_name(out_file.name + ".tmp_enc")
    try:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(in_file, "rb") as f_in, open(tmp, "wb") as f_out:
            encrypt_stream(
                f_in, f_out, password=password, chunk_size=chunk_size,
                progress_callback=progress_callback, total_bytes=in_file.stat().st_size,
            )
        tmp.replace(out_file)
        if shred:
            secure_shred(in_file)
        return out_file
    except Exception:
        _rm_quiet(tmp)
        raise


def decrypt_file(
    input_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    password: Union[str, bytes] = "",
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> Path:
    in_file = _validate_file(input_path, password, "Vault file not found")
    if output_path is not None:
        out_file = Path(output_path).resolve()
    elif in_file.name.endswith(".vault"):
        out_file = in_file.with_name(in_file.name[:-6])
        if out_file.exists():
            out_file = in_file.with_name(out_file.name + ".restored")
    else:
        out_file = in_file.with_name(in_file.name + ".decrypted")

    tmp = out_file.with_name(out_file.name + ".tmp_dec")
    try:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        total = in_file.stat().st_size
        with open(in_file, "rb") as f_in:
            magic = f_in.read(6)
            f_in.seek(0)
            if magic == MAGIC_HEADER_V2:
                with open(tmp, "wb") as f_out:
                    decrypt_stream(f_in, f_out, password=password, progress_callback=progress_callback, total_input_bytes=total)
            elif magic == MAGIC_HEADER_V1:
                tmp.write_bytes(decrypt_bytes(f_in.read(), password))
                if progress_callback:
                    progress_callback(total, total)
            else:
                raise CorruptedFileError("Unrecognized file format: missing SecureVault container header.")
        tmp.replace(out_file)
        return out_file
    except Exception:
        _rm_quiet(tmp)
        raise


# --- Batch Operations ---
@dataclass
class BatchResult:
    total_found: int = 0
    succeeded: List[Path] = field(default_factory=list)
    failed: List[Tuple[Path, str]] = field(default_factory=list)
    total_bytes: int = 0
    duration_seconds: float = 0.0

    @property
    def success_count(self) -> int:
        return len(self.succeeded)

    @property
    def failure_count(self) -> int:
        return len(self.failed)


def _run_batch(
    candidates: List[Path],
    worker: Callable[[Path], Tuple[Path, int]],
    progress_callback: Optional[Callable[[int, int, Path], None]] = None,
) -> BatchResult:
    res = BatchResult(total_found=len(candidates))
    t0 = time.perf_counter()
    for i, item in enumerate(candidates, start=1):
        if progress_callback:
            progress_callback(i, len(candidates), item)
        try:
            out, size = worker(item)
            res.succeeded.append(out)
            res.total_bytes += size
        except (VaultError, ValueError, OSError) as exc:
            res.failed.append((item, str(exc)))
    res.duration_seconds = time.perf_counter() - t0
    return res


def batch_encrypt_directory(
    directory_path: Union[str, Path],
    password: Union[str, bytes],
    recursive: bool = True,
    shred: bool = False,
    include_extensions: Optional[Set[str]] = None,
    progress_callback: Optional[Callable[[int, int, Path], None]] = None,
) -> BatchResult:
    root = Path(directory_path).resolve()
    if not root.is_dir():
        raise FileHandlingError(f"Target directory does not exist: {root}")
    candidates = [
        p for p in root.glob("**/*" if recursive else "*")
        if p.is_file() and not p.name.endswith(".vault") and not p.name.startswith(".shred_")
        and (not include_extensions or p.suffix.lower() in include_extensions)
    ]
    def _work(file_path: Path) -> Tuple[Path, int]:
        size = file_path.stat().st_size
        return encrypt_file(file_path, password=password, shred=shred), size

    return _run_batch(candidates, _work, progress_callback)


def batch_decrypt_directory(
    directory_path: Union[str, Path],
    password: Union[str, bytes],
    recursive: bool = True,
    remove_vaults: bool = False,
    progress_callback: Optional[Callable[[int, int, Path], None]] = None,
) -> BatchResult:
    root = Path(directory_path).resolve()
    if not root.is_dir():
        raise FileHandlingError(f"Target directory does not exist: {root}")
    candidates = [
        p for p in root.glob("**/*.vault" if recursive else "*.vault")
        if p.is_file() and is_vault_file(p)
    ]

    def _work(vp: Path) -> Tuple[Path, int]:
        out = decrypt_file(vp, password=password)
        size = out.stat().st_size
        if remove_vaults:
            _rm_quiet(vp)
        return out, size

    return _run_batch(candidates, _work, progress_callback)


# --- Benchmark Suite ---
_BENCH_CASES = [
    (100 * 1024, "document_sample.txt", "100 KB Text File"),
    (1 * 1024 * 1024, "scanned_doc.pdf", "1 MB PDF Document"),
    (10 * 1024 * 1024, "highres_image.png", "10 MB PNG Image"),
    (25 * 1024 * 1024, "archive_backup.zip", "25 MB Archive"),
    (50 * 1024 * 1024, "large_multipage.pdf", "50 MB Large PDF Archive"),
]


def _timed_op(fn) -> Tuple[Any, float, float]:
    tracemalloc.start()
    t0 = time.perf_counter()
    res = fn()
    dt = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return res, dt, peak / (1024 * 1024)


def run_full_benchmark_suite(output_report: Optional[Path] = None) -> List[Dict]:
    results: List[Dict] = []
    print("\n" + "=" * 80)
    print("      SecureVault - Performance & Memory Scalability Benchmark")
    print("=" * 80)
    print(f"{'Target File':<24} | {'Size':<8} | {'Enc Time':<9} | {'Enc Speed':<11} | {'Dec Time':<9} | {'Dec Speed':<11} | {'Peak RAM'}")
    print("-" * 80)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for size_bytes, filename, label in _BENCH_CASES:
            path = tmp_dir / filename
            pat = b"%PDF-1.4\n" if filename.endswith(".pdf") else b"\x89PNG\r\n\x1a\n" if filename.endswith(".png") else b"BENCHMARK_BLOCK_"
            chunk = (pat * ((65536 // len(pat)) + 1))[:65536]
            with open(path, "wb") as f:
                rem = size_bytes
                while rem > 0:
                    n = min(65536, rem)
                    f.write(chunk[:n])
                    rem -= n

            size_mb = size_bytes / (1024 * 1024)
            vp, enc_t, enc_mem = _timed_op(lambda: encrypt_file(path, password="BenchmarkPass#2026"))
            restored = path.with_name("restored_" + filename)
            _, dec_t, dec_mem = _timed_op(lambda: decrypt_file(vp, output_path=restored, password="BenchmarkPass#2026"))
            ok = verify_file_integrity(path, restored)
            _rm_quiet(vp)
            _rm_quiet(restored)

            rec = {
                "file_name": filename, "size_str": format_size(size_bytes),
                "enc_time": enc_t, "enc_throughput": size_mb / enc_t if enc_t > 0 else 0,
                "dec_time": dec_t, "dec_throughput": size_mb / dec_t if dec_t > 0 else 0,
                "peak_mem": max(enc_mem, dec_mem), "integrity": ok,
            }
            results.append(rec)
            print(
                f"{label:<24} | {rec['size_str']:<8} | {enc_t:>6.3f} s  | "
                f"{rec['enc_throughput']:>6.1f} MB/s | {dec_t:>6.3f} s  | "
                f"{rec['dec_throughput']:>6.1f} MB/s | {rec['peak_mem']:>5.2f} MB"
            )
    print("=" * 80 + "\n")

    if output_report:
        rows = [
            f"| `{r['file_name']}` | {r['size_str']} | {r['enc_time']:.3f} s | {r['enc_throughput']:.1f} MB/s | "
            f"{r['dec_time']:.3f} s | {r['dec_throughput']:.1f} MB/s | {r['peak_mem']:.2f} MB | {'PASSED' if r['integrity'] else 'FAILED'} |"
            for r in results
        ]
        output_report.parent.mkdir(parents=True, exist_ok=True)
        output_report.write_text(
            "# SecureVault Benchmark Report\n\n"
            "| File | Size | Enc Time | Enc Speed | Dec Time | Dec Speed | Peak RAM | Integrity |\n"
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
            + "\n".join(rows) + "\n",
            encoding="utf-8",
        )
        print(f"[+] Benchmark report saved to: {output_report.resolve()}")
    return results
