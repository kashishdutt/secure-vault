# SecureVault (`secure-vault`)

Password-based **AES-256-GCM** file and image encryption vault with chunked streaming I/O, **scrypt** key derivation, DoD-style plaintext shredding, batch directory processing, and both a CLI and Tkinter desktop GUI.

## Features

- **Authenticated Streaming Encryption (`SVLT02`)**: Encrypts files in 1 MB chunks using AES-256-GCM with per-chunk nonces and Associated Authenticated Data (AAD) to detect tampering, truncation, or chunk reordering.
- **Memory-Hard Key Derivation**: Uses `scrypt` (`N=16384`, `r=8`, `p=1`, 16-byte random salt, 256-bit key) for streaming/file encryption, while maintaining backward compatibility for legacy `SVLT01` (Fernet + PBKDF2-HMAC-SHA256, 600,000 iterations) containers.
- **Atomic File Writes**: Writes to temporary `.tmp_enc` / `.tmp_dec` files before replacing the destination, preventing partial output on errors.
- **Secure Shredding**: Optional 3-pass overwrite (`random` / `0x00` / `random`), `fsync`, truncate, random rename, and delete for plaintext source files (`--shred`).
- **Batch Directory Processing**: Recursively encrypts folders into `.vault` containers or decrypts `.vault` trees (with optional `--remove-vaults`).
- **Desktop GUI & CLI**: Full `argparse` CLI (`secure-vault`) and 3-tab Tkinter desktop app (`secure-vault-gui`).
- **Built-in Benchmark Suite**: Measures encryption/decryption throughput and peak memory usage across 100 KB–50 MB payloads, with optional Markdown report export.

## Requirements

- Python **3.9+**
- [`cryptography>=42.0.0`](https://pypi.org/project/cryptography/)
- `tkinter` (included with standard Python installers on Windows/macOS; on Linux install `python3-tk` if missing)

## Installation

```bash
git clone https://github.com/OGARSH/secure-vault.git
cd secure-vault

python -m venv venv
# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
# Or install as a package (registers `secure-vault` and `secure-vault-gui` commands)
pip install -e .
```

## Usage

You can invoke the tool via `python -m secure_vault ...` or (after `pip install -e .`) directly via `secure-vault` / `secure-vault-gui`.

### Desktop GUI

```bash
python -m secure_vault gui
# or
python -m secure_vault --gui
# or (if installed)
secure-vault-gui
```

The GUI provides three tabs: **Single File**, **Batch Folder**, and **System Specs**.

### CLI Commands

Show application specs and available commands:

```bash
python -m secure_vault info
```

Encrypt a single file (creates `secret.pdf.vault`; prompts for passphrase with confirmation if `-p` is omitted):

```bash
python -m secure_vault encrypt path/to/secret.pdf
# Custom output path + shred original plaintext after encryption:
python -m secure_vault encrypt path/to/secret.pdf -o vault/secret.vault -s
```

Decrypt a `.vault` file (restores original filename, or `<name>.restored` if that file already exists):

```bash
python -m secure_vault decrypt path/to/secret.pdf.vault
# Custom output path:
python -m secure_vault decrypt path/to/secret.pdf.vault -o restored.pdf
```

Batch encrypt or decrypt a directory (traverses subdirectories):

```bash
python -m secure_vault batch-encrypt path/to/folder
python -m secure_vault batch-encrypt path/to/folder -s

python -m secure_vault batch-decrypt path/to/folder
python -m secure_vault batch-decrypt path/to/folder --remove-vaults
```

Run the throughput and memory benchmark suite:

```bash
python -m secure_vault benchmark
python -m secure_vault benchmark -o benchmark_report.md
```

### Python API

```python
from secure_vault import encrypt_file, decrypt_file, batch_encrypt_directory, batch_decrypt_directory

# Encrypt and decrypt a file
vault_path = encrypt_file("photo.png", password="strong-passphrase", shred=False)
restored_path = decrypt_file(vault_path, password="strong-passphrase")

# Batch process a directory
enc_result = batch_encrypt_directory("./docs", password="strong-passphrase", recursive=True)
dec_result = batch_decrypt_directory("./docs", password="strong-passphrase", recursive=True)
```

Other exported helpers from `secure_vault` include `encrypt_stream`, `decrypt_stream`, `encrypt_bytes`, `decrypt_bytes`, `secure_shred`, `compute_sha256`, `verify_file_integrity`, `detect_file_type`, `is_vault_file`, and `run_full_benchmark_suite`.

## Container Format (`SVLT02`)

| Section | Size | Description |
| --- | --- | --- |
| Magic Header | 6 bytes | `SVLT02` |
| Salt | 16 bytes | Random `os.urandom(16)` salt for `scrypt` |
| Base Nonce | 8 bytes | Random base nonce (`base_nonce \|\| chunk_idx` = 12-byte GCM nonce) |
| Chunk Size | 4 bytes | Big-endian `uint32` (default `1048576` bytes / 1 MB) |
| Frames (`0..N`) | Variable | `>IBI` (`chunk_idx`, `is_last`, `ciphertext_len`) + AES-GCM ciphertext & 16-byte tag |

- **Chunk AAD**: `b"SVLT02" + struct.pack(">IB", chunk_idx, is_last)` binds each chunk to its position and end-of-stream flag.
- **Legacy `SVLT01` support**: `decrypt_file` and `decrypt_bytes` automatically detect `SVLT01` headers (16-byte salt + PBKDF2-HMAC-SHA256 `600,000` iterations + Fernet).

## Project Structure

```text
secure-vault/
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── README.md
└── secure_vault/
    ├── __init__.py   # Package metadata & public exports
    ├── __main__.py   # CLI entrypoint (argparse)
    ├── core.py       # Cryptography, streaming, shredding, batch & benchmark engine
    └── gui.py        # Tkinter desktop GUI
```

## Security Notes

- Always use a strong, unique passphrase—lost passphrases cannot be recovered.
- `--shred` performs 3-pass overwriting on the target file, though wear-leveling on SSDs/flash storage or copy-on-write filesystems may retain prior blocks at the hardware/filesystem layer.

## Authors

- **Kashish & Aarushi** (v1.0.0)
