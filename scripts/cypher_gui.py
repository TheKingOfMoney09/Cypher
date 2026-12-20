#!/usr/bin/env python3
"""Quick Tkinter GUI for Cypher, the key-scrambled Gödel cipher.

It is a thin front-end over the compiled Rust CLI (`target/release/cypher.exe`).

Run from anywhere:
    python scripts/cypher_gui.py

No third-party Python packages are needed (standard library + tkinter).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

APP_TITLE = "Cypher — Gödel Cipher"
TIMEOUT_SECONDS = 120


# ---------------------------------------------------------------------------
# Backend helpers (independent of Tk, easy to test)
# ---------------------------------------------------------------------------


def find_binary() -> Path | None:
    """Locate the compiled cypher executable."""
    override = os.environ.get("CYPHER_BIN")
    if override:
        candidate = Path(override).expanduser()
        return candidate if candidate.is_file() else None

    here = Path(__file__).resolve().parent
    roots = [here.parent, here, Path.cwd()]
    names = ("cypher.exe", "cypher") if os.name == "nt" else ("cypher", "cypher.exe")
    seen: set[Path] = set()
    for root in roots:
        for sub in ("target/release", "target/debug"):
            for name in names:
                candidate = root / sub / name
                if candidate in seen:
                    continue
                seen.add(candidate)
                if candidate.is_file():
                    return candidate

    found = shutil.which("cypher")
    return Path(found) if found else None


def default_output_path() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    if (repo_root / "Cargo.toml").is_file():
        return repo_root / "message.godel"
    return Path.cwd() / "message.godel"


class CypherError(Exception):
    """A user-facing error from the cypher backend."""


def _run_cypher(
    binary: Path, args: list[str], stdin_text: str
) -> subprocess.CompletedProcess[bytes]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    return subprocess.run(
        [str(binary), *args],
        input=stdin_text.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=TIMEOUT_SECONDS,
        creationflags=creationflags,
        check=False,
    )


def _error_text(proc: subprocess.CompletedProcess[bytes]) -> str:
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    if err.startswith("Error: "):
        err = err[len("Error: ") :]
    if not err:
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        err = out or f"cypher exited with code {proc.returncode}"
    return err


def encode_message(binary: Path, key: str, message: str, output_path: Path) -> str:
    """Encrypt/encode `message` under `key` and write `output_path`.

    Returns the CLI status text (token count, timing, saved path).
    """
    if key == "":
        raise CypherError("Enter a secret key (it cannot be empty).")
    proc = _run_cypher(binary, ["encode", str(output_path)], key + "\n" + message)
    if proc.returncode != 0:
        raise CypherError(_error_text(proc))
    return proc.stdout.decode("utf-8", errors="replace").strip()


def decode_message(binary: Path, key: str, input_path: Path) -> tuple[str, str]:
    """Decode `input_path` under `key`.

    Any non-empty key succeeds: the right key returns the original text, a
    different key returns a different arrangement of the tokens. Returns
    `(decoded_message, status_text)`.
    """
    if key == "":
        raise CypherError("Enter a secret key (it cannot be empty).")
    if not input_path.is_file():
        raise CypherError(f"File not found: {input_path}")

    proc = _run_cypher(binary, ["decode", str(input_path)], key + "\n")
    if proc.returncode != 0:
        raise CypherError(_error_text(proc))

    out = proc.stdout.decode("utf-8", errors="replace")
    marker = "Message: "
    index = out.find(marker)
    if index == -1:
        raise CypherError("Unexpected output from cypher:\n" + out.strip())

    status = out[:index].strip()
    message = out[index + len(marker) :]
    # The CLI prints the message with `println!`, which adds one newline.
    if message.endswith("\r\n"):
        message = message[:-2]
    elif message.endswith("\n"):
        message = message[:-1]
    return message, status


# ---------------------------------------------------------------------------
# Tkinter interface
# ---------------------------------------------------------------------------


class CypherApp:
    def __init__(self, root: tk.Tk, binary: Path | None) -> None:
        self.root = root
        self.binary = binary
        self.root.title(APP_TITLE)
        self.root.geometry("820x640")
        self.root.minsize(660, 520)

        style = ttk.Style(self.root)
        style.configure("Action.TButton", padding=(14, 6))
        style.configure("Hint.TLabel", foreground="#666666")

        self.key_var = tk.StringVar()
        self.show_key_var = tk.BooleanVar(value=False)
        self.encode_path_var = tk.StringVar(value=str(default_output_path()))
        self.decode_path_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready.")

        self._build_ui()
        self._apply_binary_state()

        self.root.bind("<Control-Return>", self._on_ctrl_enter)
        self.key_entry.focus_set()

    # ----- layout ---------------------------------------------------------

    def _build_ui(self) -> None:
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        # Shared secret key row.
        key_row = ttk.Frame(main)
        key_row.pack(fill=tk.X)
        ttk.Label(key_row, text="Secret key:").pack(side=tk.LEFT)
        self.key_entry = ttk.Entry(
            key_row, textvariable=self.key_var, show="*", width=40
        )
        self.key_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 8))
        ttk.Checkbutton(
            key_row,
            text="Show",
            variable=self.show_key_var,
            command=self._toggle_key_visibility,
        ).pack(side=tk.LEFT)

        # Tabs.
        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=(12, 8))
        self._build_encode_tab()
        self._build_decode_tab()

        # Status bar.
        self.status_label = ttk.Label(
            main, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W, padding=(8, 4)
        )
        self.status_label.pack(fill=tk.X)

    def _build_encode_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  Encode  ")

        ttk.Label(tab, text="Message to encode (plaintext):").pack(anchor=tk.W)
        self.message_text = tk.Text(
            tab, height=11, wrap=tk.WORD, undo=True, font=("Consolas", 10)
        )
        self.message_text.pack(fill=tk.BOTH, expand=True, pady=(4, 10))

        file_row = ttk.Frame(tab)
        file_row.pack(fill=tk.X)
        ttk.Label(file_row, text="Output file:").pack(side=tk.LEFT)
        ttk.Entry(file_row, textvariable=self.encode_path_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(file_row, text="Browse…", command=self._choose_encode_file).pack(
            side=tk.LEFT
        )

        action_row = ttk.Frame(tab)
        action_row.pack(fill=tk.X, pady=(12, 0))
        ttk.Label(
            action_row,
            text="Encodes to a .godel file you can share or store.",
            style="Hint.TLabel",
        ).pack(side=tk.LEFT)
        self.encode_button = ttk.Button(
            action_row,
            text="Encode and Save",
            style="Action.TButton",
            command=self._encode,
        )
        self.encode_button.pack(side=tk.RIGHT)

    def _build_decode_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  Decode  ")

        ttk.Label(tab, text="Cypher file (.godel):").pack(anchor=tk.W)
        file_row = ttk.Frame(tab)
        file_row.pack(fill=tk.X, pady=(4, 10))
        ttk.Entry(file_row, textvariable=self.decode_path_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8)
        )
        ttk.Button(file_row, text="Browse…", command=self._choose_decode_file).pack(
            side=tk.LEFT
        )

        action_row = ttk.Frame(tab)
        action_row.pack(fill=tk.X)
        ttk.Label(
            action_row,
            text="Wrong key? It still decodes — to a different arrangement.",
            style="Hint.TLabel",
        ).pack(side=tk.LEFT)
        self.decode_button = ttk.Button(
            action_row, text="Decode", style="Action.TButton", command=self._decode
        )
        self.decode_button.pack(side=tk.RIGHT)

        ttk.Label(tab, text="Decoded message:").pack(anchor=tk.W, pady=(12, 0))
        self.result_text = tk.Text(
            tab, height=11, wrap=tk.WORD, font=("Consolas", 10), state=tk.DISABLED
        )
        self.result_text.pack(fill=tk.BOTH, expand=True, pady=(4, 8))

        result_row = ttk.Frame(tab)
        result_row.pack(fill=tk.X)
        ttk.Button(result_row, text="Copy result", command=self._copy_result).pack(
            side=tk.LEFT
        )
        ttk.Label(
            result_row,
            text="Ctrl+Enter runs the action for the current tab.",
            style="Hint.TLabel",
        ).pack(side=tk.RIGHT)

    # ----- state / status -------------------------------------------------

    def _apply_binary_state(self) -> None:
        if self.binary is not None:
            return
        self._set_status(
            "cypher binary not found — run 'cargo build --release' in the Cypher folder.",
            error=True,
        )
        self.encode_button.configure(state=tk.DISABLED)
        self.decode_button.configure(state=tk.DISABLED)
        self.root.after(200, self._show_missing_binary)

    def _show_missing_binary(self) -> None:
        expected = (
            Path(__file__).resolve().parent.parent / "target" / "release" / "cypher.exe"
        )
        messagebox.showerror(
            "Cypher binary not found",
            "Could not find the compiled cypher program.\n\n"
            "Build it first from the project folder:\n"
            "    cargo build --release\n\n"
            f"Expected location:\n    {expected}",
            parent=self.root,
        )

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_var.set(text)
        try:
            self.status_label.configure(foreground="#b00020" if error else "#1b5e20")
        except tk.TclError:
            pass

    # ----- actions --------------------------------------------------------

    def _toggle_key_visibility(self) -> None:
        self.key_entry.configure(show="" if self.show_key_var.get() else "*")

    def _choose_encode_file(self) -> None:
        current = self.encode_path_var.get().strip()
        initial = Path(current) if current else default_output_path()
        chosen = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save Cypher file",
            initialdir=str(initial.parent) if initial.parent.is_dir() else None,
            initialfile=initial.name or "message.godel",
            defaultextension=".godel",
            filetypes=[("Cypher files", "*.godel"), ("All files", "*.*")],
        )
        if chosen:
            self.encode_path_var.set(chosen)

    def _choose_decode_file(self) -> None:
        current = self.decode_path_var.get().strip()
        initial = Path(current) if current else default_output_path()
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="Open Cypher file",
            initialdir=str(initial.parent) if initial.parent.is_dir() else None,
            filetypes=[("Cypher files", "*.godel"), ("All files", "*.*")],
        )
        if chosen:
            self.decode_path_var.set(chosen)

    def _encode(self) -> None:
        if self.binary is None:
            return
        key = self.key_var.get()
        message = self.message_text.get("1.0", "end-1c")
        raw_path = self.encode_path_var.get().strip()
        if not raw_path:
            self._choose_encode_file()
            raw_path = self.encode_path_var.get().strip()
            if not raw_path:
                return
        path = Path(raw_path).expanduser()

        if path.exists() and not messagebox.askyesno(
            "Overwrite file?",
            f"{path}\nalready exists.\n\nOverwrite it?",
            parent=self.root,
        ):
            return

        self.root.configure(cursor="watch")
        self.root.update_idletasks()
        try:
            status = encode_message(self.binary, key, message, path)
        except subprocess.TimeoutExpired:
            self._report_error("Encode failed", "cypher timed out.")
            return
        except (CypherError, OSError) as exc:
            self._report_error("Encode failed", str(exc))
            return
        finally:
            self.root.configure(cursor="")

        summary = " — ".join(line.strip() for line in status.splitlines() if line.strip())
        self._set_status(summary)
        # Handy: pre-fill the decode tab with what was just written.
        self.decode_path_var.set(str(path))
        messagebox.showinfo("Encoded", status, parent=self.root)

    def _decode(self) -> None:
        if self.binary is None:
            return
        key = self.key_var.get()
        raw_path = self.decode_path_var.get().strip()
        if not raw_path:
            self._choose_decode_file()
            raw_path = self.decode_path_var.get().strip()
            if not raw_path:
                return
        path = Path(raw_path).expanduser()

        self.root.configure(cursor="watch")
        self.root.update_idletasks()
        try:
            message, status = decode_message(self.binary, key, path)
        except subprocess.TimeoutExpired:
            self._report_error("Decode failed", "cypher timed out.")
            return
        except (CypherError, OSError) as exc:
            self._clear_result()
            self._report_error("Decode failed", str(exc))
            return
        finally:
            self.root.configure(cursor="")

        self._set_result(message)
        self._set_status(status or "Decoded.")

    def _copy_result(self) -> None:
        text = self.result_text.get("1.0", "end-1c")
        if not text:
            self._set_status("Nothing to copy yet — decode a file first.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        self._set_status("Decoded message copied to clipboard.")

    def _set_result(self, text: str) -> None:
        self.result_text.configure(state=tk.NORMAL)
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert("1.0", text)
        self.result_text.configure(state=tk.DISABLED)

    def _clear_result(self) -> None:
        self._set_result("")

    def _report_error(self, title: str, message: str) -> None:
        self._set_status(f"{title}: {message}", error=True)
        messagebox.showerror(title, message, parent=self.root)

    def _on_ctrl_enter(self, _event: tk.Event) -> str:
        if self.notebook.index(self.notebook.select()) == 0:
            self._encode()
        else:
            self._decode()
        return "break"


def main() -> int:
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    binary = find_binary()
    root = tk.Tk()
    CypherApp(root, binary)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
