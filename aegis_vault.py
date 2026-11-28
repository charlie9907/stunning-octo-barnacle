import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

# Optional dependencies for native AES-GCM & image thumbnails
try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

try:
    from PIL import Image, ImageTk
    HAS_PIL = True
except ImportError:
    HAS_PIL = False


# ==============================================================================
# CONFIGURATION & THEME
# ==============================================================================
APP_DIR = Path(__file__).resolve().parent / "aegis_vault_data"
META_FILE = APP_DIR / "vault_meta.json"
BLOBS_DIR = APP_DIR / "encrypted_blobs"

BG_DARK = "#0b0f19"
BG_CARD = "#131a2a"
BG_INPUT = "#1c253b"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
DANGER = "#ef4444"
SUCCESS = "#10b981"
TEXT_MAIN = "#f8fafc"
TEXT_MUTED = "#94a3b8"
BORDER = "#26324d"

PHOTO_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
VIDEO_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".webm", ".m4v"}


# ==============================================================================
# CRYPTOGRAPHY ENGINE (AES-256-GCM + PBKDF2, with pure-Python fallback)
# ==============================================================================
class VaultCrypto:
    def __init__(self):
        self.key: bytes | None = None

    def derive_key(self, pin: str, salt: bytes) -> bytes:
        if HAS_CRYPTO:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=200_000,
            )
            return kdf.derive(pin.encode("utf-8"))
        return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 200_000, dklen=32)

    def hash_pin(self, pin: str, salt: bytes) -> str:
        derived = self.derive_key(pin, salt)
        return hashlib.sha256(derived).hexdigest()

    def unlock(self, pin: str, salt: bytes):
        self.key = self.derive_key(pin, salt)

    def lock(self):
        self.key = None

    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        if not self.key:
            raise RuntimeError("Vault is locked.")
        nonce = os.urandom(12)
        if HAS_CRYPTO:
            aesgcm = AESGCM(self.key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)
            return b"AES1" + nonce + ciphertext
        # Pure-Python CTR + HMAC-SHA256 authenticated fallback
        ciphertext = self._xor_stream(plaintext, self.key, nonce)
        mac = hmac.new(self.key, nonce + ciphertext, hashlib.sha256).digest()
        return b"PYC1" + nonce + mac + ciphertext

    def decrypt_bytes(self, blob: bytes) -> bytes:
        if not self.key:
            raise RuntimeError("Vault is locked.")
        header = blob[:4]
        if header == b"AES1":
            if not HAS_CRYPTO:
                raise RuntimeError("Install 'cryptography' to decrypt AES1 blobs.")
            nonce = blob[4:16]
            ciphertext = blob[16:]
            return AESGCM(self.key).decrypt(nonce, ciphertext, None)
        elif header == b"PYC1":
            nonce = blob[4:16]
            mac = blob[16:48]
            ciphertext = blob[48:]
            expected_mac = hmac.new(self.key, nonce + ciphertext, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expected_mac):
                raise ValueError("Integrity check failed: wrong PIN or corrupted file.")
            return self._xor_stream(ciphertext, self.key, nonce)
        raise ValueError("Unknown encrypted file format.")

    @staticmethod
    def _xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
        out = bytearray(len(data))
        block_idx = 0
        pos = 0
        while pos < len(data):
            keystream = hashlib.sha256(key + nonce + block_idx.to_bytes(4, "big")).digest()
            chunk = data[pos : pos + 32]
            for i, b in enumerate(chunk):
                out[pos + i] = b ^ keystream[i]
            pos += 32
            block_idx += 1
        return bytes(out)


# ==============================================================================
# STORAGE MANAGER
# ==============================================================================
class VaultStorage:
    def __init__(self):
        APP_DIR.mkdir(parents=True, exist_ok=True)
        BLOBS_DIR.mkdir(parents=True, exist_ok=True)

    def is_initialized(self) -> bool:
        return META_FILE.exists()

    def load_meta(self) -> dict:
        if not META_FILE.exists():
            return {}
        with open(META_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def save_meta(self, meta: dict):
        with open(META_FILE, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)

    def reset_vault(self):
        if APP_DIR.exists():
            shutil.rmtree(APP_DIR)
        APP_DIR.mkdir(parents=True, exist_ok=True)
        BLOBS_DIR.mkdir(parents=True, exist_ok=True)


# ==============================================================================
# MAIN TKINTER APPLICATION
# ==============================================================================
class AegisVaultApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AegisVault — Encrypted Photo & Video Vault")
        self.geometry("1040x700")
        self.minsize(820, 560)
        self.configure(bg=BG_DARK)

        self.crypto = VaultCrypto()
        self.storage = VaultStorage()
        self.meta: dict = {}
        self.pin_buffer = ""
        self.setup_step = 1
        self.setup_first_pin = ""
        self.reset_armed = False

        self.active_filter = "all"
        self.search_query = ""
        self.thumb_cache: dict[str, ImageTk.PhotoImage] = {}
        self.temp_files: list[Path] = []

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind("<Key>", self.on_key_press)

        self.container = tk.Frame(self, bg=BG_DARK)
        self.container.pack(fill="both", expand=True)

        self.show_lock_screen()

    def clear_container(self):
        for widget in self.container.winfo_children():
            widget.destroy()

    def cleanup_temp_files(self):
        for p in self.temp_files:
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        self.temp_files.clear()

    def on_close(self):
        self.crypto.lock()
        self.cleanup_temp_files()
        self.destroy()

    # --------------------------------------------------------------------------
    # LOCK / PIN SETUP SCREEN
    # --------------------------------------------------------------------------
    def show_lock_screen(self):
        self.crypto.lock()
        self.cleanup_temp_files()
        self.thumb_cache.clear()
        self.clear_container()

        self.pin_buffer = ""
        self.reset_armed = False
        self.is_setup_mode = not self.storage.is_initialized()
        self.setup_step = 1
        self.setup_first_pin = ""

        wrapper = tk.Frame(self.container, bg=BG_DARK)
        wrapper.place(relx=0.5, rely=0.5, anchor="center")

        card = tk.Frame(
            wrapper,
            bg=BG_CARD,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=36,
            pady=32,
        )
        card.pack()

        badge_text = "FIRST-TIME SETUP • STEP 1 OF 2" if self.is_setup_mode else "VAULT LOCKED"
        badge_bg = "#1e3a8a" if self.is_setup_mode else "#1e293b"
        self.badge_lbl = tk.Label(
            card,
            text=badge_text,
            font=("Segoe UI", 9, "bold"),
            fg="#93c5fd" if self.is_setup_mode else TEXT_MUTED,
            bg=badge_bg,
            padx=10,
            pady=4,
        )
        self.badge_lbl.pack(pady=(0, 12))

        title_text = "Create Your Vault PIN" if self.is_setup_mode else "Enter Vault PIN"
        self.lock_title = tk.Label(
            card, text=title_text, font=("Segoe UI", 20, "bold"), fg=TEXT_MAIN, bg=BG_CARD
        )
        self.lock_title.pack()

        sub_text = (
            "Choose a 4 to 6 digit PIN to encrypt your media"
            if self.is_setup_mode
            else "Enter your 4 to 6 digit PIN to decrypt your vault"
        )
        self.lock_sub = tk.Label(
            card, text=sub_text, font=("Segoe UI", 10), fg=TEXT_MUTED, bg=BG_CARD
        )
        self.lock_sub.pack(pady=(4, 18))

        # PIN Display Box
        self.pin_display = tk.Label(
            card,
            text="— — — —",
            font=("Consolas", 20, "bold"),
            fg=TEXT_MAIN,
            bg=BG_INPUT,
            width=14,
            pady=10,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.pin_display.pack(pady=(0, 8))

        self.status_lbl = tk.Label(
            card, text="", font=("Segoe UI", 9, "bold"), fg=DANGER, bg=BG_CARD
        )
        self.status_lbl.pack(pady=(0, 12))

        # Keypad Grid
        keypad = tk.Frame(card, bg=BG_CARD)
        keypad.pack()

        buttons = [
            ("1", 0, 0), ("2", 0, 1), ("3", 0, 2),
            ("4", 1, 0), ("5", 1, 1), ("6", 1, 2),
            ("7", 2, 0), ("8", 2, 1), ("9", 2, 2),
            ("⌫", 3, 0), ("0", 3, 1), ("OK", 3, 2),
        ]

        for label, r, c in buttons:
            is_ok = label == "OK"
            btn = tk.Button(
                keypad,
                text=label,
                font=("Segoe UI", 13, "bold"),
                width=5,
                height=2,
                fg=TEXT_MAIN,
                bg=ACCENT if is_ok else BG_INPUT,
                activebackground=ACCENT_HOVER if is_ok else "#283552",
                activeforeground=TEXT_MAIN,
                bd=0,
                cursor="hand2",
                command=lambda val=label: self.handle_keypad(val),
            )
            btn.grid(row=r, column=c, padx=6, pady=6)

        # Encryption mode info
        enc_mode = "AES-256-GCM (PBKDF2)" if HAS_CRYPTO else "SHA-256 CTR + HMAC (Built-in)"
        tk.Label(
            card,
            text=f"Encryption: {enc_mode}",
            font=("Segoe UI", 8),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        ).pack(pady=(14, 6))

        # Two-step Reset Button
        self.reset_btn = tk.Button(
            card,
            text="Reset & Create New PIN",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            activebackground=BG_CARD,
            activeforeground=DANGER,
            bd=0,
            cursor="hand2",
            command=self.handle_reset_click,
        )
        self.reset_btn.pack(pady=(4, 0))

    def update_pin_display(self):
        if not self.pin_buffer:
            self.pin_display.config(text="— — — —", fg=TEXT_MUTED)
            return
        if self.is_setup_mode:
            # Show actual digits during setup so user can verify their new PIN
            spaced = " ".join(self.pin_buffer)
            self.pin_display.config(text=spaced, fg="#60a5fa")
        else:
            dots = " ".join("●" for _ in self.pin_buffer)
            self.pin_display.config(text=dots, fg=TEXT_MAIN)

    def on_key_press(self, event):
        # Only intercept keys on lock screen
        if self.crypto.key is not None:
            return
        if event.char and event.char.isdigit():
            self.handle_keypad(event.char)
        elif event.keysym == "BackSpace":
            self.handle_keypad("⌫")
        elif event.keysym in ("Return", "KP_Enter"):
            self.handle_keypad("OK")

    def handle_keypad(self, val: str):
        self.status_lbl.config(text="")
        if val == "⌫":
            self.pin_buffer = self.pin_buffer[:-1]
            self.update_pin_display()
            return
        if val == "OK":
            self.submit_pin()
            return
        if val.isdigit() and len(self.pin_buffer) < 6:
            self.pin_buffer += val
            self.update_pin_display()
            if len(self.pin_buffer) == 6:
                self.after(120, self.submit_pin)

    def submit_pin(self):
        if len(self.pin_buffer) < 4:
            self.status_lbl.config(text="PIN must be 4 to 6 digits.", fg=DANGER)
            return

        if self.is_setup_mode:
            if self.setup_step == 1:
                self.setup_first_pin = self.pin_buffer
                self.pin_buffer = ""
                self.setup_step = 2
                self.badge_lbl.config(text="FIRST-TIME SETUP • STEP 2 OF 2")
                self.lock_title.config(text="Confirm Your PIN")
                self.lock_sub.config(text="Re-enter the same 4 to 6 digit PIN")
                self.update_pin_display()
            else:
                if self.pin_buffer != self.setup_first_pin:
                    self.status_lbl.config(text="PINs did not match. Start over.", fg=DANGER)
                    self.setup_step = 1
                    self.setup_first_pin = ""
                    self.pin_buffer = ""
                    self.badge_lbl.config(text="FIRST-TIME SETUP • STEP 1 OF 2")
                    self.lock_title.config(text="Create Your Vault PIN")
                    self.lock_sub.config(text="Choose a 4 to 6 digit PIN to encrypt your media")
                    self.update_pin_display()
                    return

                salt = os.urandom(16)
                pin_hash = self.crypto.hash_pin(self.pin_buffer, salt)
                self.meta = {
                    "salt": salt.hex(),
                    "pin_hash": pin_hash,
                    "created_at": datetime.now().isoformat(),
                    "items": [],
                }
                self.storage.save_meta(self.meta)
                self.crypto.unlock(self.pin_buffer, salt)
                self.show_vault_screen()
        else:
            meta = self.storage.load_meta()
            salt = bytes.fromhex(meta["salt"])
            if self.crypto.hash_pin(self.pin_buffer, salt) != meta["pin_hash"]:
                self.status_lbl.config(text="Incorrect PIN. Try again.", fg=DANGER)
                self.pin_buffer = ""
                self.update_pin_display()
                return
            self.meta = meta
            self.crypto.unlock(self.pin_buffer, salt)
            self.show_vault_screen()

    def handle_reset_click(self):
        if not self.reset_armed:
            self.reset_armed = True
            self.reset_btn.config(
                text="Click again to confirm wipe & reset", fg=DANGER, font=("Segoe UI", 9, "bold")
            )
            return
        self.storage.reset_vault()
        self.show_lock_screen()

    # --------------------------------------------------------------------------
    # MAIN VAULT DASHBOARD
    # --------------------------------------------------------------------------
    def show_vault_screen(self):
        self.clear_container()

        # Top Bar
        topbar = tk.Frame(self.container, bg=BG_CARD, height=64, padx=20)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)

        tk.Label(
            topbar,
            text="🛡️ AegisVault",
            font=("Segoe UI", 15, "bold"),
            fg=TEXT_MAIN,
            bg=BG_CARD,
        ).pack(side="left")

        self.stats_lbl = tk.Label(
            topbar, text="", font=("Segoe UI", 9), fg=TEXT_MUTED, bg=BG_CARD
        )
        self.stats_lbl.pack(side="left", padx=(16, 0))

        # Right Action Buttons
        tk.Button(
            topbar,
            text="🔒 Lock Vault",
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_MAIN,
            bg="#334155",
            activebackground="#475569",
            activeforeground=TEXT_MAIN,
            bd=0,
            padx=12,
            pady=7,
            cursor="hand2",
            command=self.show_lock_screen,
        ).pack(side="right", padx=(8, 0))

        tk.Button(
            topbar,
            text="+ Import Photos / Videos",
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_MAIN,
            bg=ACCENT,
            activebackground=ACCENT_HOVER,
            activeforeground=TEXT_MAIN,
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.import_files,
        ).pack(side="right")

        # Filter & Search Toolbar
        toolbar = tk.Frame(self.container, bg=BG_DARK, padx=20, pady=12)
        toolbar.pack(fill="x")

        self.filter_btns: dict[str, tk.Button] = {}
        filters = [
            ("all", "All Media"),
            ("photo", "Photos"),
            ("video", "Videos"),
            ("fav", "★ Favorites"),
        ]
        for key, label in filters:
            btn = tk.Button(
                toolbar,
                text=label,
                font=("Segoe UI", 9, "bold"),
                fg=TEXT_MAIN,
                bg=ACCENT if self.active_filter == key else BG_CARD,
                activebackground=ACCENT_HOVER,
                activeforeground=TEXT_MAIN,
                bd=0,
                padx=12,
                pady=6,
                cursor="hand2",
                command=lambda k=key: self.set_filter(k),
            )
            btn.pack(side="left", padx=(0, 6))
            self.filter_btns[key] = btn

        # Search input
        search_var = tk.StringVar(value=self.search_query)
        search_var.trace_add("write", lambda *_: self.on_search(search_var.get()))
        search_entry = tk.Entry(
            toolbar,
            textvariable=search_var,
            font=("Segoe UI", 10),
            fg=TEXT_MAIN,
            bg=BG_INPUT,
            insertbackground=TEXT_MAIN,
            bd=0,
            width=26,
        )
        search_entry.pack(side="right", ipady=5, padx=(6, 0))
        tk.Label(
            toolbar, text="Search:", font=("Segoe UI", 9), fg=TEXT_MUTED, bg=BG_DARK
        ).pack(side="right")

        # Scrollable Media Grid Canvas
        grid_wrapper = tk.Frame(self.container, bg=BG_DARK)
        grid_wrapper.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        self.canvas = tk.Canvas(grid_wrapper, bg=BG_DARK, highlightthickness=0)
        scrollbar = tk.Scrollbar(grid_wrapper, orient="vertical", command=self.canvas.yview)
        self.grid_frame = tk.Frame(self.canvas, bg=BG_DARK)

        self.grid_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas_window = self.canvas.create_window((0, 0), window=self.grid_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.canvas.bind("<Configure>", self.on_canvas_resize)
        self.render_media_grid()

    def on_canvas_resize(self, event):
        self.canvas.itemconfig(self.canvas_window, width=event.width)
        self.render_media_grid()

    def set_filter(self, key: str):
        self.active_filter = key
        for k, btn in self.filter_btns.items():
            btn.config(bg=ACCENT if k == key else BG_CARD)
        self.render_media_grid()

    def on_search(self, query: str):
        self.search_query = query.strip().lower()
        self.render_media_grid()

    # --------------------------------------------------------------------------
    # IMPORTING & ENCRYPTING FILES
    # --------------------------------------------------------------------------
    def import_files(self):
        paths = filedialog.askopenfilenames(
            title="Select Photos or Videos to Encrypt into Vault",
            filetypes=[
                ("Media Files", "*.jpg *.jpeg *.png *.gif *.webp *.bmp *.mp4 *.mov *.avi *.mkv *.webm *.m4v"),
                ("All Files", "*.*"),
            ],
        )
        if not paths:
            return

        imported = 0
        for raw_path in paths:
            src = Path(raw_path)
            ext = src.suffix.lower()
            media_type = "video" if ext in VIDEO_EXTS else "photo"

            raw_bytes = src.read_bytes()
            encrypted_blob = self.crypto.encrypt_bytes(raw_bytes)

            item_id = f"{int(time.time() * 1000)}_{os.urandom(4).hex()}"
            blob_filename = f"{item_id}.enc"
            (BLOBS_DIR / blob_filename).write_bytes(encrypted_blob)

            self.meta["items"].insert(
                0,
                {
                    "id": item_id,
                    "name": src.name,
                    "ext": ext,
                    "type": media_type,
                    "size": len(raw_bytes),
                    "blob": blob_filename,
                    "favorite": False,
                    "added_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
                },
            )
            imported += 1

        self.storage.save_meta(self.meta)
        self.render_media_grid()

        if imported and messagebox.askyesno(
            "Delete Original Files?",
            f"Encrypted {imported} file(s) into your vault.\n\nDo you want to permanently delete the unencrypted original file(s) from disk?",
        ):
            for raw_path in paths:
                try:
                    Path(raw_path).unlink()
                except OSError:
                    pass

    # --------------------------------------------------------------------------
    # RENDERING THE ENCRYPTED MEDIA GRID
    # --------------------------------------------------------------------------
    def get_thumbnail(self, item: dict) -> ImageTk.PhotoImage | None:
        if not HAS_PIL or item["type"] != "photo":
            return None
        item_id = item["id"]
        if item_id in self.thumb_cache:
            return self.thumb_cache[item_id]

        try:
            blob_path = BLOBS_DIR / item["blob"]
            decrypted = self.crypto.decrypt_bytes(blob_path.read_bytes())
            from io import BytesIO

            img = Image.open(BytesIO(decrypted))
            img.thumbnail((240, 150))
            tk_img = ImageTk.PhotoImage(img)
            self.thumb_cache[item_id] = tk_img
            return tk_img
        except Exception:
            return None

    def format_size(self, num_bytes: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if num_bytes < 1024:
                return f"{num_bytes:.1f} {unit}" if unit != "B" else f"{num_bytes} B"
            num_bytes /= 1024
        return f"{num_bytes:.1f} TB"

    def render_media_grid(self):
        for w in self.grid_frame.winfo_children():
            w.destroy()

        items = self.meta.get("items", [])
        total_size = sum(i.get("size", 0) for i in items)
        self.stats_lbl.config(
            text=f"{len(items)} item(s) • {self.format_size(total_size)} encrypted"
        )

        filtered = []
        for item in items:
            if self.active_filter == "photo" and item["type"] != "photo":
                continue
            if self.active_filter == "video" and item["type"] != "video":
                continue
            if self.active_filter == "fav" and not item.get("favorite"):
                continue
            if self.search_query and self.search_query not in item["name"].lower():
                continue
            filtered.append(item)

        if not filtered:
            empty = tk.Frame(self.grid_frame, bg=BG_DARK, pady=80)
            empty.pack(fill="both", expand=True)
            tk.Label(
                empty,
                text="No encrypted media found",
                font=("Segoe UI", 14, "bold"),
                fg=TEXT_MAIN,
                bg=BG_DARK,
            ).pack()
            tk.Label(
                empty,
                text="Click '+ Import Photos / Videos' above to encrypt files into your vault.",
                font=("Segoe UI", 10),
                fg=TEXT_MUTED,
                bg=BG_DARK,
            ).pack(pady=(6, 0))
            return

        canvas_width = max(self.canvas.winfo_width(), 780)
        cols = max(2, canvas_width // 255)

        for idx, item in enumerate(filtered):
            r, c = divmod(idx, cols)
            card = tk.Frame(
                self.grid_frame,
                bg=BG_CARD,
                highlightbackground=BORDER,
                highlightthickness=1,
                width=235,
                height=230,
            )
            card.grid(row=r, column=c, padx=8, pady=8, sticky="nsew")
            card.grid_propagate(False)

            # Preview Area
            preview_box = tk.Frame(card, bg="#0f172a", height=138, cursor="hand2")
            preview_box.pack(fill="x")
            preview_box.pack_propagate(False)

            thumb = self.get_thumbnail(item)
            if thumb:
                lbl = tk.Label(preview_box, image=thumb, bg="#0f172a", cursor="hand2")
                lbl.pack(expand=True)
                lbl.bind("<Button-1>", lambda e, it=item: self.open_item(it))
            else:
                icon = "🎬 VIDEO" if item["type"] == "video" else "🖼️ PHOTO"
                lbl = tk.Label(
                    preview_box,
                    text=f"{icon}\n{item['ext'].upper()}",
                    font=("Segoe UI", 12, "bold"),
                    fg="#60a5fa" if item["type"] == "video" else "#34d399",
                    bg="#0f172a",
                    cursor="hand2",
                )
                lbl.pack(expand=True)
                lbl.bind("<Button-1>", lambda e, it=item: self.open_item(it))

            preview_box.bind("<Button-1>", lambda e, it=item: self.open_item(it))

            # Title & Meta
            short_name = item["name"] if len(item["name"]) <= 24 else item["name"][:21] + "..."
            tk.Label(
                card,
                text=short_name,
                font=("Segoe UI", 9, "bold"),
                fg=TEXT_MAIN,
                bg=BG_CARD,
                anchor="w",
            ).pack(fill="x", padx=10, pady=(6, 0))

            tk.Label(
                card,
                text=f"{self.format_size(item['size'])} • {item['added_at']}",
                font=("Segoe UI", 8),
                fg=TEXT_MUTED,
                bg=BG_CARD,
                anchor="w",
            ).pack(fill="x", padx=10)

            # Action Row
            actions = tk.Frame(card, bg=BG_CARD)
            actions.pack(fill="x", padx=8, pady=(6, 6))

            fav_txt = "★" if item.get("favorite") else "☆"
            tk.Button(
                actions,
                text=fav_txt,
                font=("Segoe UI", 10, "bold"),
                fg="#fbbf24" if item.get("favorite") else TEXT_MUTED,
                bg=BG_INPUT,
                bd=0,
                width=3,
                cursor="hand2",
                command=lambda it=item: self.toggle_favorite(it),
            ).pack(side="left", padx=(0, 4))

            tk.Button(
                actions,
                text="Open",
                font=("Segoe UI", 8, "bold"),
                fg=TEXT_MAIN,
                bg=ACCENT,
                bd=0,
                padx=8,
                pady=3,
                cursor="hand2",
                command=lambda it=item: self.open_item(it),
            ).pack(side="left", padx=(0, 4))

            tk.Button(
                actions,
                text="Export",
                font=("Segoe UI", 8),
                fg=TEXT_MAIN,
                bg=BG_INPUT,
                bd=0,
                padx=7,
                pady=3,
                cursor="hand2",
                command=lambda it=item: self.export_item(it),
            ).pack(side="left", padx=(0, 4))

            tk.Button(
                actions,
                text="🗑",
                font=("Segoe UI", 9),
                fg=DANGER,
                bg=BG_INPUT,
                bd=0,
                width=3,
                cursor="hand2",
                command=lambda it=item: self.delete_item(it),
            ).pack(side="right")

    # --------------------------------------------------------------------------
    # VIEW, FAVORITE, EXPORT & DELETE ACTIONS
    # --------------------------------------------------------------------------
    def open_item(self, item: dict):
        try:
            blob_path = BLOBS_DIR / item["blob"]
            decrypted = self.crypto.decrypt_bytes(blob_path.read_bytes())
        except Exception as exc:
            messagebox.showerror("Decryption Error", str(exc))
            return

        # If Pillow is available and it's a photo, show an in-app viewer window
        if HAS_PIL and item["type"] == "photo":
            from io import BytesIO

            win = tk.Toplevel(self)
            win.title(f"AegisVault Viewer — {item['name']}")
            win.configure(bg=BG_DARK)
            win.geometry("820x620")

            img = Image.open(BytesIO(decrypted))
            img.thumbnail((780, 560))
            photo = ImageTk.PhotoImage(img)

            lbl = tk.Label(win, image=photo, bg=BG_DARK)
            lbl.image = photo  # Keep reference
            lbl.pack(expand=True, padx=16, pady=16)
            return

        # For videos or when Pillow is not installed, decrypt to a temp file and launch OS player
        fd, tmp_path_str = tempfile.mkstemp(suffix=item["ext"], prefix="aegis_")
        os.close(fd)
        tmp_path = Path(tmp_path_str)
        tmp_path.write_bytes(decrypted)
        self.temp_files.append(tmp_path)

        if sys.platform.startswith("win"):
            os.startfile(str(tmp_path))
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(tmp_path)])
        else:
            subprocess.Popen(["xdg-open", str(tmp_path)])

    def toggle_favorite(self, item: dict):
        item["favorite"] = not item.get("favorite", False)
        self.storage.save_meta(self.meta)
        self.render_media_grid()

    def export_item(self, item: dict):
        dest = filedialog.asksaveasfilename(
            title="Export Decrypted File",
            initialfile=item["name"],
            defaultextension=item["ext"],
        )
        if not dest:
            return
        try:
            blob_path = BLOBS_DIR / item["blob"]
            decrypted = self.crypto.decrypt_bytes(blob_path.read_bytes())
            Path(dest).write_bytes(decrypted)
            messagebox.showinfo("Exported", f"Decrypted file saved to:\n{dest}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))

    def delete_item(self, item: dict):
        if not messagebox.askyesno(
            "Delete Encrypted File",
            f"Permanently delete '{item['name']}' from your vault?",
        ):
            return
        blob_path = BLOBS_DIR / item["blob"]
        if blob_path.exists():
            blob_path.unlink()
        self.meta["items"] = [i for i in self.meta["items"] if i["id"] != item["id"]]
        self.thumb_cache.pop(item["id"], None)
        self.storage.save_meta(self.meta)
        self.render_media_grid()


if __name__ == "__main__":
    app = AegisVaultApp()
    app.mainloop()
