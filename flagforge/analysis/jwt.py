"""JSON Web Token parsing for CTF triage (no verification required).

Flags frequently hide in a JWT payload, or the token uses ``alg: none`` / a
weak HMAC secret. This module only *decodes* tokens; cracking a weak HS256
secret is handled by the hashing path when relevant.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


def b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except (binascii.Error, ValueError):
        return b""


def find_jwts(text: str) -> list[str]:
    return list(dict.fromkeys(_JWT_RE.findall(text)))


def decode_jwt(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    header_raw = b64url_decode(parts[0])
    payload_raw = b64url_decode(parts[1])
    if not payload_raw:
        return None
    out: dict = {"header_text": header_raw.decode("utf-8", "replace"),
                 "payload_text": payload_raw.decode("utf-8", "replace"),
                 "alg": None, "header": None, "payload": None}
    try:
        out["header"] = json.loads(header_raw)
        out["alg"] = out["header"].get("alg")
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        out["payload"] = json.loads(payload_raw)
    except (json.JSONDecodeError, ValueError):
        pass
    return out
