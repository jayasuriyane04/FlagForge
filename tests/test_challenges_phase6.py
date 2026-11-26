"""New challenge types: JWT, base64url, password-protected ZIP."""
import base64

import pytest

from flagforge.analysis.jwt import decode_jwt, find_jwts
from flagforge.solvers.crypto.encodings import try_base64url
from flagforge.solvers.forensics.parsers import crack_zip, is_encrypted_zip


def test_base64url_decode():
    raw = b"flag{url_safe}\xff\xfe"
    enc = base64.urlsafe_b64encode(raw).rstrip(b"=")
    assert try_base64url(enc) == raw


def test_base64url_ignores_standard_base64():
    # No url-safe chars present -> base64url decoder declines (standard handles it)
    assert try_base64url(b"aGVsbG8") is None


def test_jwt_find_and_decode():
    header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(b'{"flag":"flag{jwt}"}').rstrip(b"=").decode()
    token = f"{header}.{payload}."
    text = f"cookie: session={token}; path=/"
    found = find_jwts(text)
    assert token in found
    jwt = decode_jwt(token)
    assert jwt["alg"] == "none"
    assert "flag{jwt}" in jwt["payload_text"]


def test_zip_crack():
    pyzipper = pytest.importorskip("pyzipper")
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        z = td / "locked.zip"
        with pyzipper.AESZipFile(z, "w", compression=pyzipper.ZIP_DEFLATED,
                                 encryption=pyzipper.WZ_AES) as zf:
            zf.setpassword(b"secret")
            zf.writestr("flag.txt", "flag{zip_cracked}")
        assert is_encrypted_zip(z)
        pw, files = crack_zip(z, td / "out", ["wrong", "nope", "secret"])
        assert pw == "secret"
        assert any(f.read_text() == "flag{zip_cracked}" for f in files if f.suffix == ".txt")
