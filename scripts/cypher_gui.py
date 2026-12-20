#!/usr/bin/env python3
"""Quick Tkinter GUI for Cypher, the key-scrambled Gödel cipher.

Everything is text: encode a message into either a giant decimal number or
Base64 text, and decode by pasting that text back. No files are read or
written by the GUI.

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
from tkinter import messagebox, ttk

APP_TITLE = "Cypher — Gödel Cipher (text only)"
TIMEOUT_SECONDS = 120

FORMATS = ("number", "base64")
TAB_TITLES = {"number": "Giant Number", "base64": "Base64"}
NOUNS = {"number": "number", "base64": "Base64"}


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


def _status_text(proc: subprocess.CompletedProcess[bytes]) -> str:
    status = proc.stderr.decode("utf-8", errors="replace").strip()
    return " — ".join(line.strip() for line in status.splitlines() if line.strip())


def encode_text(
    binary: Path, key: str, message: str, fmt: str
) -> tuple[str, str]:
    """Encode `message` under `key` and return `(encoded_text, status)`.

    `fmt` is ``"number"`` (giant decimal integer text) or ``"base64"``.
    """
    if fmt not in FORMATS:
        raise ValueError(f"unknown format: {fmt}")
    if key == "":
        raise CypherError("Enter a secret key (it cannot be empty).")
    proc = _run_cypher(binary, [f"encode-{fmt}"], key + "\n" + message)
    if proc.returncode != 0:
        raise CypherError(_error_text(proc))
    encoded = proc.stdout.decode("utf-8", errors="replace").strip()
    if not encoded:
        raise CypherError("cypher returned no encoded text.")
    return encoded, _status_text(proc)


def decode_text(
    binary: Path, key: str, encoded: str, fmt: str
) -> tuple[str, str]:
    """Decode encoded text under `key` and return `(message, status)`.

    Any non-empty key succeeds: the right key returns the original text, a
    different key returns a different arrangement of the tokens.
    """
    if fmt not in FORMATS:
        raise ValueError(f"unknown format: {fmt}")
    if key == "":
        raise CypherError("Enter a secret key (it cannot be empty).")
    encoded = encoded.strip()
    if not encoded:
        raise CypherError(f"Paste the encoded {NOUNS[fmt]} text first.")
    proc = _run_cypher(binary, [f"decode-{fmt}"], key + "\n" + encoded)
    if proc.returncode != 0:
        raise CypherError(_error_text(proc))
    message = proc.stdout.decode("utf-8", errors="replace")
    return message, _status_text(proc)


# ---------------------------------------------------------------------------
# Tkinter interface
# ---------------------------------------------------------------------------


class CypherApp:
    def __init__(self, root: tk.Tk, binary: Path | None) -> None:
        self.root = root
        self.binary = binary
        self.tab_order = list(FORMATS)
        self.tabs: dict[str, dict[str, tk.Text]] = {}
        self.action_buttons: list[ttk.Button] = []

        self.root.title(APP_TITLE)
        self.root.geometry("940x780")
        self.root.minsize(720, 600)

        style = ttk.Style(self.root)
        style.configure("Action.TButton", padding=(14, 6))
        style.configure("Hint.TLabel", foreground="#666666")

        self.key_var = tk.StringVar()
        self.show_key_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready — text only, nothing is saved to disk.")

        self._build_ui()
        self._apply_binary_state()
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
        ttk.Label(
            key_row,
            text="Text only — nothing is saved to disk",
            style="Hint.TLabel",
        ).pack(side=tk.LEFT, padx=(16, 0))
        self.key_entry.bind(
            "<Control-Return>", lambda _e: self._shortcut(None, encode=True)
        )
        self.key_entry.bind(
            "<Control-Shift-Return>", lambda _e: self._shortcut(None, encode=False)
        )

        # Tabs: Giant Number and Base64.
        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=(12, 8))
        self._build_text_tab(
            "number",
            "  Giant Number  ",
            "Giant number (decimal text):",
        )
        self._build_text_tab(
            "base64",
            "  Base64  ",
            "Base64 text:",
        )

        # Status bar.
        self.status_label = ttk.Label(
            main,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W,
            padding=(8, 4),
        )
        self.status_label.pack(fill=tk.X)

    def _build_text_tab(self, fmt: str, tab_title: str, encoded_label: str) -> None:
        noun = NOUNS[fmt]
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text=tab_title)

        # Plaintext message box.
        message_header = ttk.Frame(tab)
        message_header.pack(fill=tk.X)
        ttk.Label(message_header, text="Message (plain text):").pack(side=tk.LEFT)
        ttk.Button(
            message_header,
            text="Copy message",
            command=lambda: self._copy_message(fmt),
        ).pack(side=tk.RIGHT)

        message_text = tk.Text(
            tab, height=8, wrap=tk.WORD, undo=True, font=("Consolas", 10)
        )
        message_text.pack(fill=tk.BOTH, expand=True, pady=(4, 8))

        # Encode / decode buttons.
        action_row = ttk.Frame(tab)
        action_row.pack(fill=tk.X, pady=(0, 8))
        encode_button = ttk.Button(
            action_row,
            text=f"Encode to {noun}  ▸",
            style="Action.TButton",
            command=lambda: self._encode(fmt),
        )
        encode_button.pack(side=tk.LEFT)
        decode_button = ttk.Button(
            action_row,
            text=f"◂  Decode {noun} to message",
            command=lambda: self._decode(fmt),
        )
        decode_button.pack(side=tk.LEFT, padx=(8, 0))
        ttk.Label(
            action_row,
            text="Ctrl+Enter encode  ·  Ctrl+Shift+Enter decode",
            style="Hint.TLabel",
        ).pack(side=tk.RIGHT)

        # Encoded text box (editable so text can be pasted in for decoding).
        encoded_header = ttk.Frame(tab)
        encoded_header.pack(fill=tk.X)
        ttk.Label(encoded_header, text=encoded_label).pack(side=tk.LEFT)
        ttk.Button(
            encoded_header,
            text=f"Copy {noun}",
            command=lambda: self._copy_encoded(fmt),
        ).pack(side=tk.RIGHT)

        encoded_text = tk.Text(
            tab, height=8, wrap=tk.CHAR, undo=False, font=("Consolas", 10)
        )
        encoded_text.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        message_text.bind(
            "<Control-Return>", lambda _e: self._shortcut(fmt, encode=True)
        )
        message_text.bind(
            "<Control-Shift-Return>", lambda _e: self._shortcut(fmt, encode=False)
        )
        encoded_text.bind(
            "<Control-Return>", lambda _e: self._shortcut(fmt, encode=True)
        )
        encoded_text.bind(
            "<Control-Shift-Return>", lambda _e: self._shortcut(fmt, encode=False)
        )

        self.tabs[fmt] = {"message": message_text, "encoded": encoded_text}
        self.action_buttons.extend([encode_button, decode_button])

    # ----- state / status -------------------------------------------------

    def _apply_binary_state(self) -> None:
        if self.binary is not None:
            return
        self._set_status(
            "cypher binary not found — run 'cargo build --release' in the Cypher folder.",
            error=True,
        )
        for button in self.action_buttons:
            button.configure(state=tk.DISABLED)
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

    def _set_busy(self, busy: bool) -> None:
        self.root.configure(cursor="watch" if busy else "")
        if busy:
            self.root.update_idletasks()

    def _current_format(self) -> str:
        return self.tab_order[self.notebook.index(self.notebook.select())]

    # ----- actions --------------------------------------------------------

    def _toggle_key_visibility(self) -> None:
        self.key_entry.configure(show="" if self.show_key_var.get() else "*")

    def _encode(self, fmt: str) -> None:
        if self.binary is None:
            return
        tab = self.tabs[fmt]
        key = self.key_var.get()
        message = tab["message"].get("1.0", "end-1c")
        noun = NOUNS[fmt]

        self._set_busy(True)
        try:
            encoded, status = encode_text(self.binary, key, message, fmt)
        except subprocess.TimeoutExpired:
            self._report_error(f"Encode to {noun} failed", "cypher timed out.")
            return
        except (CypherError, OSError) as exc:
            self._report_error(f"Encode to {noun} failed", str(exc))
            return
        finally:
            self._set_busy(False)

        self._set_widget_text(tab["encoded"], encoded)
        self._set_status(
            f"Encoded to {noun}: {status}" if status else f"Encoded to {noun}."
        )

    def _decode(self, fmt: str) -> None:
        if self.binary is None:
            return
        tab = self.tabs[fmt]
        key = self.key_var.get()
        encoded = tab["encoded"].get("1.0", "end-1c")
        noun = NOUNS[fmt]

        self._set_busy(True)
        try:
            message, status = decode_text(self.binary, key, encoded, fmt)
        except subprocess.TimeoutExpired:
            self._report_error(f"Decode from {noun} failed", "cypher timed out.")
            return
        except (CypherError, OSError) as exc:
            self._report_error(f"Decode from {noun} failed", str(exc))
            return
        finally:
            self._set_busy(False)

        self._set_widget_text(tab["message"], message)
        self._set_status(status or f"Decoded from {noun}.")

    def _copy_message(self, fmt: str) -> None:
        self._copy_widget(self.tabs[fmt]["message"], f"{TAB_TITLES[fmt]} message")

    def _copy_encoded(self, fmt: str) -> None:
        self._copy_widget(
            self.tabs[fmt]["encoded"], f"{TAB_TITLES[fmt]} encoded text"
        )

    def _copy_widget(self, widget: tk.Text, label: str) -> None:
        text = widget.get("1.0", "end-1c")
        if not text:
            self._set_status(f"Nothing to copy — {label} is empty.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        self._set_status(f"Copied {label} to clipboard ({len(text):,} characters).")

    @staticmethod
    def _set_widget_text(widget: tk.Text, text: str) -> None:
        widget.delete("1.0", tk.END)
        widget.insert("1.0", text)

    def _report_error(self, title: str, message: str) -> None:
        self._set_status(f"{title}: {message}", error=True)
        messagebox.showerror(title, message, parent=self.root)

    def _shortcut(self, fmt: str | None, encode: bool) -> str:
        target = fmt if fmt is not None else self._current_format()
        if encode:
            self._encode(target)
        else:
            self._decode(target)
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
