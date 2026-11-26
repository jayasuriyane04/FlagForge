"""Phase 2 hashing: rule mangling, format id, external-tool parsers."""
import hashlib

from flagforge.solvers.hashing.crack import _mangle, crack, default_wordlists
from flagforge.solvers.hashing.external import (
    HASHCAT_MODES,
    JOHN_FORMATS,
    parse_hashcat_potfile,
    parse_john_show,
)
from flagforge.solvers.hashing.identify import identify


def test_mangle_includes_rules():
    variants = set(_mangle("Password"))
    assert "Password" in variants
    assert "PASSWORD" in variants
    assert "P@$$w0rd" in variants            # leetspeak rule
    assert any(v.endswith("2024") for v in variants)


def test_crack_with_leet_rule():
    # 'secret' leet-mangled -> '$3cr37'; ensure a leet digest is reachable
    target = hashlib.md5("$3cr37".encode()).hexdigest()
    res = crack(target, ["md5"])
    assert res is not None and res.plaintext == "$3cr37"


def test_reversed_word_rule():
    target = hashlib.sha1("drowssap".encode()).hexdigest()  # 'password' reversed
    res = crack(target, ["sha1"])
    assert res is not None and res.plaintext == "drowssap"


def test_identify_new_prefixes():
    assert identify("$argon2id$v=19$m=65536,t=3,p=4$abc$def").candidates == ["argon2"]
    assert identify("$P$Babcdefghijklmnopqrstuv").candidates == ["phpass"]
    assert identify("pbkdf2_sha256$260000$salt$hash").candidates == ["django-pbkdf2"]


def test_parse_john_show():
    out = ("admin:password123:1001:1001:::\n"
           "1 password hash cracked, 0 left\n")
    parsed = parse_john_show(out)
    assert parsed.get("admin") == "password123"


def test_parse_hashcat_show():
    out = "5f4dcc3b5aa765d61d8327deb882cf99:password\n"
    parsed = parse_hashcat_potfile(out)
    assert parsed["5f4dcc3b5aa765d61d8327deb882cf99"] == "password"


def test_mode_tables_consistent():
    assert HASHCAT_MODES["md5"] == 0
    assert JOHN_FORMATS["ntlm"] == "nt"


def test_default_wordlists_is_list():
    assert isinstance(default_wordlists(), list)
