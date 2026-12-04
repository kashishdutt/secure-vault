"""Tkinter Desktop GUI for SecureVault."""

from pathlib import Path
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from secure_vault import __author__, __phase__, __version__
from secure_vault.core import (
    DecryptionError,
    batch_decrypt_directory,
    batch_encrypt_directory,
    decrypt_file,
    encrypt_file,
    format_size,
)


class SecureVaultGUI(tk.Tk):
    """Main Desktop GUI Window for SecureVault."""

    def __init__(self):
        super().__init__()
        self.title(f"SecureVault - File & Image Encryption Vault (v{__version__})")
        self.geometry("720x560")
        self.minsize(660, 500)
        try:
            ttk.Style(self).theme_use("clam")
        except tk.TclError:
            pass
        self._build_ui()

    def _build_ui(self):
        header = ttk.Frame(self, padding="12 8")
        header.pack(fill=tk.X)
        ttk.Label(header, text="Secure File & Image Encryption Vault", font=("Segoe UI", 15, "bold")).pack(anchor=tk.W)
        ttk.Label(header, text=f"AES-256-GCM + scrypt | {__phase__}", foreground="#555555").pack(anchor=tk.W)

        nb = ttk.Notebook(self)
        nb.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 10))
        single_tab, batch_tab, about_tab = ttk.Frame(nb, padding=10), ttk.Frame(nb, padding=10), ttk.Frame(nb, padding=10)
        nb.add(single_tab, text="  Single File  ")
        nb.add(batch_tab, text="  Batch Folder  ")
        nb.add(about_tab, text="  System Specs  ")

        self._build_single_tab(single_tab)
        self._build_batch_tab(batch_tab)
        self._build_about_tab(about_tab)

    def _add_path_row(self, parent, title: str, var: tk.StringVar, browse_cmd, btn_label: str) -> None:
        frame = ttk.LabelFrame(parent, text=f" {title} ", padding=8)
        frame.pack(fill=tk.X, pady=(0, 8))
        ttk.Entry(frame, textvariable=var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Button(frame, text=btn_label, command=browse_cmd).pack(side=tk.RIGHT)

    def _add_log_box(self, parent, title: str) -> tk.Text:
        frame = ttk.LabelFrame(parent, text=f" {title} ", padding=6)
        frame.pack(fill=tk.BOTH, expand=True)
        box = tk.Text(frame, height=8, wrap=tk.WORD, font=("Consolas", 9))
        box.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb = ttk.Scrollbar(frame, command=box.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        box.config(yscrollcommand=sb.set)
        return box

    @staticmethod
    def _append_log(widget: tk.Text, msg: str) -> None:
        widget.insert(tk.END, msg + "\n")
        widget.see(tk.END)

    def _build_single_tab(self, tab: ttk.Frame) -> None:
        self.file_path_var = tk.StringVar()
        self._add_path_row(tab, "Target File", self.file_path_var, self._browse_file, "Browse...")

        cred = ttk.LabelFrame(tab, text=" Security Credentials ", padding=8)
        cred.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(cred, text="Passphrase:").grid(row=0, column=0, sticky=tk.W, pady=4)
        self.pwd_var = tk.StringVar()
        self.entry_pwd = ttk.Entry(cred, textvariable=self.pwd_var, show="•", width=35)
        self.entry_pwd.grid(row=0, column=1, sticky=tk.W, padx=8)
        self.show_pwd_var = tk.BooleanVar()
        ttk.Checkbutton(
            cred, text="Show Passphrase", variable=self.show_pwd_var,
            command=lambda: self.entry_pwd.config(show="" if self.show_pwd_var.get() else "•"),
        ).grid(row=0, column=2, sticky=tk.W)
        self.shred_var = tk.BooleanVar()
        ttk.Checkbutton(cred, text="Securely shred original file after encryption", variable=self.shred_var).grid(
            row=1, column=1, columnspan=2, sticky=tk.W, pady=4
        )

        btns = ttk.Frame(tab)
        btns.pack(fill=tk.X, pady=6)
        self.btn_encrypt = ttk.Button(btns, text="Encrypt File", command=lambda: self._run_single(True))
        self.btn_encrypt.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_decrypt = ttk.Button(btns, text="Decrypt File", command=lambda: self._run_single(False))
        self.btn_decrypt.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(6, 0))

        self.single_progress = ttk.Progressbar(tab, mode="determinate")
        self.single_progress.pack(fill=tk.X, pady=6)
        self.log_text = self._add_log_box(tab, "Activity Log")
        self._append_log(self.log_text, "Ready. Select a file and enter a passphrase.")

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select File",
            filetypes=[("All Files", "*.*"), ("Vault Files", "*.vault"), ("PDF", "*.pdf"), ("Images", "*.png;*.jpg;*.jpeg;*.bmp")],
        )
        if path:
            self.file_path_var.set(path)

    def _set_busy(self, busy: bool) -> None:
        state = tk.DISABLED if busy else tk.NORMAL
        self.btn_encrypt.config(state=state)
        self.btn_decrypt.config(state=state)
        if busy:
            self.single_progress.config(value=0)

    def _run_single(self, encrypt: bool) -> None:
        target, pwd = self.file_path_var.get().strip(), self.pwd_var.get()
        if not target or not Path(target).is_file():
            messagebox.showerror("Invalid File", "Please select a valid target file.")
            return
        if not pwd:
            messagebox.showerror("Password Required", "Please enter a passphrase.")
            return
        shred = encrypt and self.shred_var.get()
        if shred and not messagebox.askyesno("Confirm Shredding", "Shredding permanently destroys the original file. Proceed?"):
            return

        self._set_busy(True)
        op = "encryption" if encrypt else "decryption"
        self._append_log(self.log_text, f"\n[+] Starting {op}: {Path(target).name}")

        def worker():
            try:
                cb = lambda d, t: self.after(0, lambda p=(d / t * 100 if t > 0 else 100): self.single_progress.config(value=p))
                out = encrypt_file(target, password=pwd, shred=shred, progress_callback=cb) if encrypt else decrypt_file(target, password=pwd, progress_callback=cb)
                msg = f"[SUCCESS] {'Vault created' if encrypt else 'File restored'}: {out.name} ({format_size(out.stat().st_size)})"
                self.after(0, lambda: (self._append_log(self.log_text, msg), self._set_busy(False), self.single_progress.config(value=100), messagebox.showinfo("Success", msg)))
            except DecryptionError:
                err = "[ERROR] Decryption failed: incorrect passphrase or corrupted data."
                self.after(0, lambda: (self._append_log(self.log_text, err), self._set_busy(False), self.single_progress.config(value=0), messagebox.showerror("Operation Failed", err)))
            except Exception as exc:
                err = f"[ERROR] {op.title()} failed: {exc}"
                self.after(0, lambda: (self._append_log(self.log_text, err), self._set_busy(False), self.single_progress.config(value=0), messagebox.showerror("Operation Failed", err)))

        threading.Thread(target=worker, daemon=True).start()

    def _build_batch_tab(self, tab: ttk.Frame) -> None:
        self.batch_folder_var = tk.StringVar()
        self._add_path_row(
            tab, "Target Directory", self.batch_folder_var,
            lambda: (d := filedialog.askdirectory(title="Select Folder")) and self.batch_folder_var.set(d),
            "Browse Folder...",
        )

        opt = ttk.LabelFrame(tab, text=" Batch Options & Credentials ", padding=8)
        opt.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(opt, text="Passphrase:").grid(row=0, column=0, sticky=tk.W, pady=4)
        self.batch_pwd_var = tk.StringVar()
        ttk.Entry(opt, textvariable=self.batch_pwd_var, show="•", width=35).grid(row=0, column=1, sticky=tk.W, padx=8)
        self.batch_recursive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="Process subdirectories recursively", variable=self.batch_recursive_var).grid(row=1, column=1, sticky=tk.W)
        self.batch_shred_var = tk.BooleanVar()
        ttk.Checkbutton(opt, text="Shred plaintext files after encryption", variable=self.batch_shred_var).grid(row=2, column=1, sticky=tk.W)

        btns = ttk.Frame(tab)
        btns.pack(fill=tk.X, pady=6)
        ttk.Button(btns, text="Batch Encrypt Directory", command=lambda: self._run_batch(True)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        ttk.Button(btns, text="Batch Decrypt Directory", command=lambda: self._run_batch(False)).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(6, 0))

        self.batch_progress = ttk.Progressbar(tab, mode="determinate")
        self.batch_progress.pack(fill=tk.X, pady=6)
        self.batch_log_text = self._add_log_box(tab, "Batch Activity Log")

    def _run_batch(self, encrypt: bool) -> None:
        folder, pwd = self.batch_folder_var.get().strip(), self.batch_pwd_var.get()
        if not folder or not Path(folder).is_dir():
            messagebox.showerror("Invalid Folder", "Please select a valid directory.")
            return
        if not pwd:
            messagebox.showerror("Password Required", "Please enter a passphrase.")
            return
        rec, shred = self.batch_recursive_var.get(), self.batch_shred_var.get()
        op = "encryption" if encrypt else "decryption"
        self._append_log(self.batch_log_text, f"\n[+] Scanning directory for batch {op}: {folder}")

        def worker():
            def cb(i, n, p):
                self.after(0, lambda pct=(i / n * 100 if n > 0 else 100): self.batch_progress.config(value=pct))
                self.after(0, lambda name=p.name: self._append_log(self.batch_log_text, f"[{i}/{n}] {name}..."))

            res = (
                batch_encrypt_directory(folder, password=pwd, recursive=rec, shred=shred, progress_callback=cb)
                if encrypt else
                batch_decrypt_directory(folder, password=pwd, recursive=rec, progress_callback=cb)
            )
            msg = f"Batch {op} complete in {res.duration_seconds:.2f}s!\nTotal: {res.total_found} | Succeeded: {res.success_count} | Failed: {res.failure_count}"
            self.after(0, lambda: (self._append_log(self.batch_log_text, f"[RESULT] {msg}"), messagebox.showinfo("Batch Complete", msg)))

        threading.Thread(target=worker, daemon=True).start()

    def _build_about_tab(self, tab: ttk.Frame) -> None:
        specs = (
            f"SECURE FILE & IMAGE ENCRYPTION VAULT (v{__version__})\n"
            f"Authors: {__author__} | Guide: Mr. Nitesh Sharma\nPhase: {__phase__}\n\n"
            "• Cipher    : AES-256-GCM (1 MB Chunked Streaming, SVLT02)\n"
            "• KDF       : scrypt (N=16384, r=8, p=1, 256-bit key)\n"
            "• Memory    : Strict O(1) RAM (< 5 MB)\n"
            "• Integrity : 128-bit GHASH tag + monotonic chunk counter AAD\n"
            "• Shredding : DoD 5220.22-M 3-pass wipe with os.fsync\n"
            "• Legacy    : Automatic SVLT01 (Fernet) backward compatibility"
        )
        box = tk.Text(tab, font=("Consolas", 9), wrap=tk.WORD, padx=8, pady=8)
        box.insert(tk.END, specs)
        box.config(state=tk.DISABLED)
        box.pack(fill=tk.BOTH, expand=True)


def run_gui() -> None:
    SecureVaultGUI().mainloop()


if __name__ == "__main__":
    run_gui()
