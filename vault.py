"""Password vault core: a master password protects one encrypted file. No GUI code here.

How it works, in short:
- You choose a master password. It is never stored anywhere.
- A random salt (stored in the file) and the master password go through the scrypt
  key-derivation function to produce a key.
- The whole list of entries is encrypted as one blob with Fernet (AES-128-CBC + HMAC).
- A wrong master password is caught because the blob fails its HMAC check, not by
  comparing against a stored hash of the password.
- Without the master password, the vault file is just noise.

This is a learning project. For real passwords, use an audited manager
(Bitwarden, KeePass, 1Password). Writing your own is how you learn why they exist.
"""
import base64
import csv
import json
import math
import os
import secrets
import string
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = 1
SCRYPT_N = 2 ** 15          # ~32 MB of memory per guess; makes brute force slow
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
AMBIGUOUS = "Il1O0"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


class WrongPassword(Exception):
    """The master password is wrong, or the vault file has been changed."""


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def derive_key(master_password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
    """Turn a master password into a Fernet key. Same password + salt always gives
    the same key; a different salt gives a completely different key."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=n, r=r, p=p)
    raw = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)        # Fernet wants a url-safe base64 key


@dataclass
class Entry:
    title: str = ""
    username: str = ""
    email: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    id: str = field(default_factory=lambda: secrets.token_hex(8))
    updated_at: str = field(default_factory=now_iso)

    def matches(self, query):
        q = query.lower()
        return any(q in (getattr(self, name) or "").lower()
                   for name in ("title", "username", "email", "url", "notes"))


class Vault:
    def __init__(self, path, key, kdf, entries):
        self.path = path
        self._key = key
        self._fernet = Fernet(key)
        self._kdf = kdf                 # {"name","n","r","p","salt" (base64 str)}
        self.entries = entries          # list[Entry]

    # --- create / open ---

    @staticmethod
    def _new_kdf():
        salt = os.urandom(16)
        return {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
                "salt": base64.b64encode(salt).decode()}, salt

    @classmethod
    def create(cls, path, master_password):
        if os.path.exists(path):
            raise FileExistsError(path)
        if not master_password:
            raise ValueError("The master password cannot be empty.")
        kdf, salt = cls._new_kdf()
        key = derive_key(master_password, salt)
        vault = cls(path, key, kdf, [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path, master_password):
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        kdf = doc["kdf"]
        salt = base64.b64decode(kdf["salt"])
        key = derive_key(master_password, salt, kdf["n"], kdf["r"], kdf["p"])
        try:
            plain = Fernet(key).decrypt(doc["data"].encode())
        except InvalidToken:
            raise WrongPassword() from None
        rows = json.loads(plain.decode("utf-8"))
        entries = [Entry(**row) for row in rows]
        return cls(path, key, kdf, entries)

    # --- persistence ---

    def save(self):
        rows = [asdict(e) for e in self.entries]
        blob = self._fernet.encrypt(json.dumps(rows).encode("utf-8"))
        doc = {"version": VERSION, "kdf": self._kdf, "data": blob.decode()}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        os.replace(tmp, self.path)      # Atomic: a crash never leaves a half-written vault

    # --- entries ---

    def add(self, entry):
        self.entries.append(entry)
        return entry

    def get(self, entry_id):
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        raise KeyError(entry_id)

    def update(self, entry_id, **changes):
        entry = self.get(entry_id)
        for name, value in changes.items():
            setattr(entry, name, value)
        entry.updated_at = now_iso()
        return entry

    def delete(self, entry_id):
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        return len(self.entries) < before

    def search(self, query):
        if not query or not query.strip():
            return list(self.entries)
        return [e for e in self.entries if e.matches(query)]

    def change_master_password(self, new_password):
        if not new_password:
            raise ValueError("The master password cannot be empty.")
        self._kdf, salt = self._new_kdf()
        self._key = derive_key(new_password, salt)
        self._fernet = Fernet(self._key)
        self.save()


# --- Password generator and strength (no GUI, no vault needed) ---

def generate_password(length=20, lower=True, upper=True, digits=True, symbols=True,
                      avoid_ambiguous=True):
    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("Choose at least one character type.")
    if avoid_ambiguous:
        pools = [["".join(c for c in pool if c not in AMBIGUOUS)][0] for pool in pools]
    length = max(length, len(pools))        # Room for one character of each chosen type
    alphabet = "".join(pools)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pool for c in pw) for pool in pools):   # One of each type
            return pw


def password_strength(pw):
    """A rough entropy estimate in bits, assuming the password is random across the
    character classes it uses. It is only an upper bound: a reused password or one
    from a wordlist is far weaker than this suggests."""
    if not pw:
        return 0, "empty"
    classes = 0
    classes += 26 if any(c.islower() for c in pw) else 0
    classes += 26 if any(c.isupper() for c in pw) else 0
    classes += 10 if any(c.isdigit() for c in pw) else 0
    classes += len(SYMBOLS) if any(not c.isalnum() for c in pw) else 0
    bits = round(len(pw) * math.log2(classes)) if classes else 0
    label = ("very weak" if bits < 40 else "weak" if bits < 60 else
             "fair" if bits < 80 else "strong" if bits < 120 else "very strong")
    return bits, label


# --- Plain CSV import/export (for migrating in and out) ---

def import_csv(path):
    """Read a plain CSV into entries. Accepts common column names."""
    entries = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            low = {(k or "").lower().strip().replace(" ", "_"): (v or "") for k, v in row.items()}
            entries.append(Entry(
                title=low.get("title") or low.get("site_name") or low.get("site") or low.get("name", ""),
                username=low.get("username") or low.get("user_name", ""),
                email=low.get("email", ""),
                password=low.get("password", ""),
                url=low.get("url", ""),
                notes=low.get("notes", "")))
    return entries


def export_csv(path, entries):
    """Write a plain, UNENCRYPTED CSV. Only for moving into a real manager; delete it after."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["title", "username", "email", "password", "url", "notes"])
        for e in entries:
            writer.writerow([e.title, e.username, e.email, e.password, e.url, e.notes])
