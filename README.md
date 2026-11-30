# Password Vault

A desktop password manager built to learn how encryption and key management
actually work. One master password unlocks one encrypted file.

![Vault](docs/main.png)

> **A learning project.** For real passwords, use an audited manager like
> Bitwarden, KeePass or 1Password. Writing your own is how you learn why they exist.

## Known limitations

- Python cannot reliably wipe secrets from memory, so decrypted entries may stay
  in RAM until the process exits.
- The clipboard is cleared after 20 seconds, but clipboard history tools
  (such as Windows clipboard history, Win+V) may keep a copy.
- The vault has not been audited. It protects a file at rest, not a compromised computer.

## Run

```
pip install -r requirements.txt
python password_vault.py
```

## Test

```
python test_vault.py
```

## How the security works

- You choose a **master password**. It is never stored anywhere.
- A random **salt** (stored in the file) and the master password go through the
  **scrypt** key-derivation function to produce a key. scrypt is memory-hard, so
  guessing the master password is slow and expensive.
- The whole list of entries is encrypted as one blob with **Fernet** (AES-128-CBC
  with an HMAC), decrypted into memory only while the vault is unlocked.
- A **wrong master password** is caught because the blob fails its HMAC check, not
  by comparing against a stored password hash. The same check detects a vault file
  that has been tampered with.
- Without the master password, the vault file is just noise.

## Features

- Create and unlock an encrypted vault; auto-lock after inactivity
- Add, edit, delete and search entries (title, username, email, URL, notes)
- Strong password generator (`secrets`), with a rough strength estimate
- Copy username or password to the clipboard, cleared automatically after 20 seconds
- Change the master password (re-derives the key with a new salt, re-encrypts)
- Import from a plain CSV; export to a plain CSV (clearly warned, for migration only)

## What the first version got wrong

This is a rewrite of an old script. Its mistakes are the lesson:

- **The key was generated fresh on every run**, and the line that saved it was
  commented out. So anything encrypted in one session could never be decrypted in
  the next — the data was lost. Encryption without key management is useless. The
  key now comes from your master password every time, via the stored salt.
- **No master password:** anyone who opened the app saw everything. Now nothing is
  readable without it.
- **Encryption was manual and per-row**, and the plain CSV held passwords in clear
  text. The vault is now always encrypted at rest; plaintext only exists in memory
  while unlocked, or in an export you asked for.

## Project layout

- `vault.py`: the vault, key derivation, generator and CSV helpers — no GUI code
- `test_vault.py`: tests for encryption, wrong passwords, tampering, CRUD and the generator
- `password_vault.py`: the Tkinter app on top of the vault
