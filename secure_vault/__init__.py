"""SecureVault - Password-Based File & Image Encryption Vault."""

from secure_vault.core import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_ITERATIONS,
    DEFAULT_SALT_SIZE,
    DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R,
    MAGIC_HEADER,
    MAGIC_HEADER_V1,
    MAGIC_HEADER_V2,
    BatchResult,
    CorruptedFileError,
    DecryptionError,
    FileHandlingError,
    VaultError,
    batch_decrypt_directory,
    batch_encrypt_directory,
    compute_sha256,
    decrypt_bytes,
    decrypt_file,
    decrypt_stream,
    derive_key,
    derive_key_pbkdf2,
    derive_key_scrypt,
    detect_file_type,
    encrypt_bytes,
    encrypt_file,
    encrypt_stream,
    format_size,
    generate_salt,
    get_app_info,
    is_vault_file,
    run_full_benchmark_suite,
    secure_shred,
    verify_file_integrity,
)

__version__ = "1.0.0"
__phase__ = "Aug - Dec (Complete AES-256-GCM Vault)"
__author__ = "Kashish & Aarushi"

__all__ = [
    "__version__", "__phase__", "__author__",
    "VaultError", "DecryptionError", "CorruptedFileError", "FileHandlingError",
    "DEFAULT_SALT_SIZE", "DEFAULT_ITERATIONS", "DEFAULT_SCRYPT_N", "DEFAULT_SCRYPT_R", "DEFAULT_SCRYPT_P",
    "DEFAULT_CHUNK_SIZE", "generate_salt", "derive_key", "derive_key_scrypt", "derive_key_pbkdf2",
    "encrypt_bytes", "decrypt_bytes", "encrypt_file", "decrypt_file",
    "encrypt_stream", "decrypt_stream", "secure_shred",
    "BatchResult", "batch_encrypt_directory", "batch_decrypt_directory",
    "detect_file_type", "compute_sha256", "verify_file_integrity",
    "format_size", "get_app_info", "is_vault_file", "run_full_benchmark_suite",
    "MAGIC_HEADER", "MAGIC_HEADER_V1", "MAGIC_HEADER_V2",
]
