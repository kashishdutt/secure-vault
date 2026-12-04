"""Command-line interface for SecureVault."""

import argparse
import getpass
from pathlib import Path
import sys

from secure_vault import __author__, __phase__, __version__
from secure_vault.core import (
    VaultError,
    batch_decrypt_directory,
    batch_encrypt_directory,
    decrypt_file,
    encrypt_file,
    format_size,
    get_app_info,
    is_vault_file,
    run_full_benchmark_suite,
)


def _prompt_password(prompt: str = "Enter passphrase: ", confirm: bool = False) -> str:
    while True:
        pwd = getpass.getpass(prompt)
        if not pwd:
            print("[ERROR] Passphrase cannot be empty.")
            continue
        if confirm and pwd != getpass.getpass("Confirm passphrase: "):
            print("[ERROR] Passphrases do not match. Please try again.\n")
            continue
        return pwd


def _progress_cb(done: int, total: int) -> None:
    pct = (done / total * 100) if total > 0 else 100
    print(f"\r    Progress: {done / (1024*1024):.1f} / {total / (1024*1024):.1f} MB ({pct:.0f}%)", end="", flush=True)


def handle_encrypt(args: argparse.Namespace) -> int:
    path = Path(args.file).resolve()
    if not path.is_file():
        print(f"[ERROR] Target file does not exist: {path}")
        return 1
    pwd = args.password or _prompt_password("Enter encryption passphrase: ", confirm=True)
    print(f"\n[+] Encrypting: {path.name} ({format_size(path.stat().st_size)})" + (" [SHRED]" if args.shred else ""))
    try:
        cb = _progress_cb if path.stat().st_size > 5 * 1024 * 1024 else None
        out = encrypt_file(path, output_path=args.output, password=pwd, shred=args.shred, progress_callback=cb)
        print(f"\n[SUCCESS] Encrypted vault: {out} ({format_size(out.stat().st_size)})")
        return 0
    except (VaultError, ValueError) as exc:
        print(f"\n[ERROR] Encryption failed: {exc}")
        return 1


def handle_decrypt(args: argparse.Namespace) -> int:
    path = Path(args.file).resolve()
    if not path.is_file():
        print(f"[ERROR] Target vault file does not exist: {path}")
        return 1
    if not is_vault_file(path):
        print(f"[WARN] '{path.name}' may not be a valid SecureVault container.")
    pwd = args.password or _prompt_password("Enter decryption passphrase: ")
    print(f"\n[+] Decrypting: {path.name} ({format_size(path.stat().st_size)})")
    try:
        cb = _progress_cb if path.stat().st_size > 5 * 1024 * 1024 else None
        out = decrypt_file(path, output_path=args.output, password=pwd, progress_callback=cb)
        print(f"\n[SUCCESS] Restored file: {out} ({format_size(out.stat().st_size)})")
        return 0
    except (VaultError, ValueError) as exc:
        print(f"\n[ERROR] Decryption failed: {exc}")
        return 1


def _run_batch_cmd(args: argparse.Namespace, encrypt: bool) -> int:
    folder = Path(args.directory).resolve()
    if not folder.is_dir():
        print(f"[ERROR] Target directory does not exist: {folder}")
        return 1
    action = "encryption" if encrypt else "decryption"
    pwd = args.password or _prompt_password(f"Enter batch {action} passphrase: ", confirm=encrypt)
    print(f"\n[+] Batch {action} on: {folder} (Recursive: {args.recursive})")
    cb = lambda i, n, p: print(f"    [{i}/{n}] {p.name}...")

    res = (
        batch_encrypt_directory(folder, password=pwd, recursive=args.recursive, shred=args.shred, progress_callback=cb)
        if encrypt else
        batch_decrypt_directory(folder, password=pwd, recursive=args.recursive, remove_vaults=args.remove_vaults, progress_callback=cb)
    )
    print(
        f"\n{'=' * 56}\n"
        f"  Batch {action.title()} Summary ({res.duration_seconds:.2f}s)\n"
        f"  Found: {res.total_found} | Succeeded: {res.success_count} | Failed: {res.failure_count} | Volume: {format_size(res.total_bytes)}\n"
        f"{'=' * 56}"
    )
    return 0 if res.failure_count == 0 else 1


def handle_gui(_: argparse.Namespace) -> int:
    from secure_vault.gui import run_gui
    run_gui()
    return 0


def handle_benchmark(args: argparse.Namespace) -> int:
    run_full_benchmark_suite(output_report=Path(args.output) if args.output else None)
    return 0


def handle_info(_: argparse.Namespace) -> int:
    info = get_app_info()
    print(
        f"{'=' * 68}\n"
        f"  {info['app_name']} - File & Image Encryption Vault (v{__version__})\n"
        f"{'=' * 68}\n"
        f"  Phase   : {__phase__}\n"
        f"  Status  : {info['status']} | Authors: {__author__}\n"
        f"  Cipher  : {info['cipher']} | KDF: {info['kdf']}\n"
        f"  Commands: encrypt, decrypt, batch-encrypt, batch-decrypt, gui, benchmark, info\n"
        f"{'=' * 68}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m secure_vault", description="SecureVault CLI (AES-256-GCM)")
    parser.add_argument("--gui", action="store_true", help="Launch Tkinter desktop GUI")
    sub = parser.add_subparsers(dest="command", help="Available subcommands")

    for name, help_txt in [("encrypt", "Encrypt a file"), ("decrypt", "Decrypt a .vault container")]:
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("file", help="Target file path")
        p.add_argument("-o", "--output", help="Optional output path")
        p.add_argument("-p", "--password", help="Passphrase")
        if name == "encrypt":
            p.add_argument("-s", "--shred", action="store_true", help="Shred plaintext after encryption")

    for name, help_txt in [("batch-encrypt", "Batch encrypt a directory"), ("batch-decrypt", "Batch decrypt a directory")]:
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("directory", help="Target directory path")
        p.add_argument("-r", "--recursive", action="store_true", default=True, help="Traverse subdirectories")
        p.add_argument("-p", "--password", help="Passphrase")
        if name == "batch-encrypt":
            p.add_argument("-s", "--shred", action="store_true", help="Shred plaintext sources")
        else:
            p.add_argument("--remove-vaults", action="store_true", help="Remove .vault files after decryption")

    bench = sub.add_parser("benchmark", help="Run throughput and memory benchmark suite")
    bench.add_argument("-o", "--output", default=None, help="Optional Markdown output report path")
    sub.add_parser("gui", help="Launch Tkinter desktop GUI")
    sub.add_parser("info", help="Show system specifications")
    return parser


def main() -> None:
    if "--gui" in sys.argv:
        sys.exit(handle_gui(argparse.Namespace()))
    if len(sys.argv) == 1:
        handle_info(argparse.Namespace())
        return

    parser = build_parser()
    args = parser.parse_args()
    handlers = {
        "encrypt": handle_encrypt,
        "decrypt": handle_decrypt,
        "batch-encrypt": lambda a: _run_batch_cmd(a, encrypt=True),
        "batch-decrypt": lambda a: _run_batch_cmd(a, encrypt=False),
        "benchmark": handle_benchmark,
        "gui": handle_gui,
        "info": handle_info,
    }
    if args.gui:
        sys.exit(handle_gui(args))
    fn = handlers.get(args.command)
    sys.exit(fn(args)) if fn else parser.print_help()


if __name__ == "__main__":
    main()
