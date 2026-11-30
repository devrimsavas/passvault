"""Tests for the vault core. They use a temporary file, never a real vault."""
import json
import os
import tempfile

import vault as v


def temp_path():
    path = os.path.join(tempfile.mkdtemp(), "test.vault")
    return path


def test_create_then_open_with_right_password():
    path = temp_path()
    vault = v.Vault.create(path, "correct horse battery")
    vault.add(v.Entry(title="GitHub", username="dev", password="s3cret"))
    vault.save()
    reopened = v.Vault.open(path, "correct horse battery")
    assert len(reopened.entries) == 1
    assert reopened.entries[0].title == "GitHub"
    assert reopened.entries[0].password == "s3cret"


def test_wrong_password_is_rejected():
    path = temp_path()
    vault = v.Vault.create(path, "right-password")
    vault.add(v.Entry(title="Bank", password="money"))
    vault.save()
    try:
        v.Vault.open(path, "WRONG-password")
        raise AssertionError("wrong password should not open the vault")
    except v.WrongPassword:
        pass


def test_file_on_disk_leaks_nothing():
    path = temp_path()
    vault = v.Vault.create(path, "master")
    vault.add(v.Entry(title="Steam", username="player1", password="PLAINTEXT_SECRET"))
    vault.save()
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    assert "PLAINTEXT_SECRET" not in raw
    assert "player1" not in raw and "Steam" not in raw
    doc = json.loads(raw)
    assert "salt" in doc["kdf"] and "data" in doc        # salt is stored, the key is not


def test_tampered_file_is_detected():
    path = temp_path()
    v.Vault.create(path, "master").save()
    with open(path, encoding="utf-8") as f:
        doc = json.loads(f.read())
    token = doc["data"]
    doc["data"] = token[:-6] + ("AAAAAA" if token[-6:] != "AAAAAA" else "BBBBBB")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    try:
        v.Vault.open(path, "master")
        raise AssertionError("a changed vault should not open")
    except v.WrongPassword:
        pass


def test_same_password_and_salt_gives_same_key():
    salt = os.urandom(16)
    assert v.derive_key("pw", salt) == v.derive_key("pw", salt)
    assert v.derive_key("pw", salt) != v.derive_key("pw", os.urandom(16))
    assert v.derive_key("pw", salt) != v.derive_key("other", salt)


def test_add_update_delete_get_search():
    vault = v.Vault.create(temp_path(), "m")
    a = vault.add(v.Entry(title="Gmail", email="me@gmail.com", username="me"))
    vault.add(v.Entry(title="GitLab", username="dev"))
    vault.update(a.id, password="new-pass")
    assert vault.get(a.id).password == "new-pass"
    assert {e.title for e in vault.search("git")} == {"GitLab"}
    assert {e.title for e in vault.search("me")} == {"Gmail"}
    assert len(vault.search("")) == 2
    assert vault.delete(a.id) is True and vault.delete("nope") is False
    assert len(vault.entries) == 1


def test_update_refreshes_timestamp():
    vault = v.Vault.create(temp_path(), "m")
    e = vault.add(v.Entry(title="X", updated_at="2020-01-01T00:00:00+00:00"))
    vault.update(e.id, password="y")
    assert e.updated_at != "2020-01-01T00:00:00+00:00"


def test_change_master_password():
    path = temp_path()
    vault = v.Vault.create(path, "old-master")
    vault.add(v.Entry(title="Email", password="keepme"))
    vault.save()
    vault.change_master_password("new-master")
    try:
        v.Vault.open(path, "old-master")
        raise AssertionError("old password must stop working")
    except v.WrongPassword:
        pass
    reopened = v.Vault.open(path, "new-master")
    assert reopened.entries[0].password == "keepme"


def test_create_refuses_overwrite_and_empty_password():
    path = temp_path()
    v.Vault.create(path, "m")
    try:
        v.Vault.create(path, "m")
        raise AssertionError("must not overwrite an existing vault")
    except FileExistsError:
        pass
    try:
        v.Vault.create(temp_path(), "")
        raise AssertionError("empty master password must be refused")
    except ValueError:
        pass


def test_generate_password_respects_options():
    pw = v.generate_password(length=24, symbols=False, avoid_ambiguous=True)
    assert len(pw) == 24
    assert all(c not in v.AMBIGUOUS for c in pw)
    assert not any(c in v.SYMBOLS for c in pw)
    assert any(c.isdigit() for c in pw) and any(c.isupper() for c in pw)
    assert len({v.generate_password() for _ in range(20)}) == 20     # Random each time
    try:
        v.generate_password(lower=False, upper=False, digits=False, symbols=False)
        raise AssertionError("no character types should fail")
    except ValueError:
        pass


def test_password_strength_increases_with_length_and_classes():
    assert v.password_strength("")[0] == 0
    short = v.password_strength("abcdef")[0]
    longer = v.password_strength("abcdefghijklmnop")[0]
    mixed = v.password_strength("Abc123!@# xyz")[0]
    assert short < longer
    assert mixed > v.password_strength("aaaaaaaaaaaaa")[0]
    assert v.password_strength(v.generate_password(24))[1] in ("strong", "very strong")


def test_csv_round_trip_and_messy_headers():
    vault = v.Vault.create(temp_path(), "m")
    vault.add(v.Entry(title="A", username="u", email="e@x.com", password="p", url="x.com", notes="n"))
    out = os.path.join(tempfile.mkdtemp(), "out.csv")
    v.export_csv(out, vault.entries)
    back = v.import_csv(out)
    assert back[0].title == "A" and back[0].password == "p"
    messy = os.path.join(tempfile.mkdtemp(), "messy.csv")
    with open(messy, "w", encoding="utf-8") as f:
        f.write("Site Name,User Name,Email,Password\nwww.google.com,bob,bob@x.com,pw123\n")
    imported = v.import_csv(messy)
    assert imported[0].title == "www.google.com" and imported[0].username == "bob"


if __name__ == "__main__":
    tests = [f for name, f in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
    print(f"All {len(tests)} tests passed")
