from __future__ import annotations

from ...analysis import decode_jwt, find_jwts
from ...models import Category, FlagCandidate
from ..base import SolveContext, Solver, SolverResult
from .classical import (
    affine_all,
    atbash,
    caesar_all,
    rail_fence_all,
    rot13,
    rot47,
    vigenere_auto,
    vigenere_try_keys,
)
from .encodings import decode_chains, try_base64, try_hex
from .rsa import attempt_rsa, parse_rsa
from .scoring import english_score
from .text_codes import a1z26_decode, morse_decode
from .xor import break_repeating_xor, recover_key_from_crib, single_byte_xor, xor_with_key

_CRYPTO_WORDS = ("cipher", "encode", "decode", "decrypt", "encrypt", "rsa", "xor",
                 "base64", "base32", "caesar", "rot", "vigenere", "key", "crypto")
_COMMON_VIG_KEYS = ["key", "secret", "password", "flag", "cipher", "vigenere", "crypto"]
_FLAG_CRIBS = [b"flag{", b"FLAG{", b"CTF{", b"ctf{", b"picoCTF{"]


class CryptoSolver(Solver):
    name = "crypto"
    categories = [Category.CRYPTO]
    priority = 10   # cheap + high value, run early

    def applicable(self, ctx: SolveContext) -> float:
        score = 0.25
        hints = ctx.recon.category_hints()
        score += min(0.4, hints.get(Category.CRYPTO, 0.0))
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in _CRYPTO_WORDS):
            score += 0.3
        if ctx.scratch.get("encoded_blobs"):
            score += 0.2
        return min(score, 1.0)

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        blobs = _gather_blobs(ctx)
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        best_plain: tuple[float, str] | None = None

        crib_list = _FLAG_CRIBS + _format_cribs(ctx.flag_format)

        for origin, blob in blobs:
            text = blob.decode("utf-8", "replace")

            # 1) Layered encodings (base64/32/85/hex/binary/decimal/url).
            for dec in decode_chains(blob):
                chain = ">".join(dec.chain)
                found = ctx.scan(dec.text, f"crypto:decode[{chain}] <{origin}>", confidence=0.9)
                candidates.extend(found)
                if not found:
                    best_plain = _track_plain(best_plain, dec.text, f"decode[{chain}]")

            # 1a) JWTs: decode header/payload, scan payload, flag weak alg.
            for tok in find_jwts(text):
                jwt = decode_jwt(tok)
                if not jwt:
                    continue
                found = ctx.scan(jwt["payload_text"], f"crypto:jwt-payload <{origin}>", 0.9)
                candidates.extend(found)
                if (jwt.get("alg") or "").lower() in ("none", ""):
                    notes.append(f"JWT uses alg={jwt.get('alg')!r} (unverified/none) <{origin}>")

            # 1b) Text codes: Morse and A1Z26 (letters/digits only).
            for decoder, tag in ((morse_decode, "morse"), (a1z26_decode, "a1z26")):
                decoded = decoder(text)
                if decoded:
                    found = ctx.scan(decoded, f"crypto:{tag} <{origin}>", 0.85)
                    candidates.extend(found)
                    if not found:
                        best_plain = _track_plain(best_plain, decoded, tag)

            # 2) Classical ciphers on the (possibly hex-decoded) text.
            cipher_text = _as_text_for_ciphers(blob)
            cipher_runs = []
            cipher_runs.extend(caesar_all(cipher_text)[:3])
            cipher_runs.append(rot13(cipher_text))
            cipher_runs.append(rot47(cipher_text))
            cipher_runs.append(atbash(cipher_text))
            cipher_runs.extend(rail_fence_all(cipher_text)[:2])
            cipher_runs.extend(vigenere_try_keys(cipher_text, _vig_keys(ctx))[:3])
            cipher_runs.extend(vigenere_auto(cipher_text)[:2])
            cipher_runs.extend(affine_all(cipher_text)[:3])
            for r in cipher_runs:
                found = _scan_brute(ctx, r.text, f"crypto:{r.method}[{r.key}] <{origin}>", 0.9)
                candidates.extend(found)
                if not found:
                    best_plain = _track_plain(best_plain, r.text, f"{r.method}[{r.key}]")

            # 3) XOR (operate on raw bytes; also on hex/base64-decoded bytes).
            for data, tag in _xor_inputs(blob):
                for r in single_byte_xor(data):
                    found = _scan_brute(ctx, r.text, f"crypto:xor-single[{r.key}]{tag} <{origin}>", 0.9)
                    candidates.extend(found)
                for r in break_repeating_xor(data):
                    found = _scan_brute(ctx, r.text, f"crypto:xor-repeating[key={r.key}]{tag} <{origin}>", 0.85)
                    candidates.extend(found)
                for crib in crib_list:
                    key = recover_key_from_crib(data, crib)
                    if key:
                        r = xor_with_key(data, key)
                        # Crib attacks force the output to start with the crib, so
                        # gate on dominance: a genuine XOR plaintext fills the line,
                        # a manufactured fragment inside junk does not.
                        found = _scan_brute(ctx, r.text, f"crypto:xor-crib[key={r.key}]{tag} <{origin}>", 0.95)
                        candidates.extend(found)

            # 4) RSA weak-parameter analysis.
            rsa_params = parse_rsa(text)
            if rsa_params.n or rsa_params.c:
                res = attempt_rsa(rsa_params)
                if res.get("plaintext"):
                    pt = res["plaintext"].decode("utf-8", "replace")
                    found = ctx.scan(pt, f"crypto:rsa[{res['method']}] <{origin}>", confidence=0.95)
                    candidates.extend(found)
                    notes.append(f"RSA: {res['method']} -> {pt!r}")
                    best_plain = _track_plain(best_plain, pt, f"rsa[{res['method']}]")

        candidates = _dedupe(candidates)
        discoveries = {}
        if best_plain:
            discoveries["best_plaintext"] = {"score": round(best_plain[0], 3), "text": best_plain[1][:200]}
        summary = (
            f"crypto: {len(blobs)} input(s); {len(candidates)} flag candidate(s)"
            + (f"; best plaintext score {best_plain[0]:.2f}" if best_plain else "")
        )
        return SolverResult(
            ok=bool(candidates),
            summary=summary,
            candidates=candidates,
            discoveries=discoveries,
            notes=notes,
        )


# --------------------------------------------------------------------------- #
def _gather_blobs(ctx: SolveContext) -> list[tuple[str, bytes]]:
    blobs: list[tuple[str, bytes]] = []
    if ctx.challenge.description:
        blobs.append(("description", ctx.challenge.description.encode()))
    # Long strings pulled out during recon.
    for name, strings in ctx.recon.strings_by_artifact.items():
        for s in strings:
            if len(s) >= 8:
                blobs.append((f"string:{name}", s.encode()))
    # Small text files in full.
    for art in ctx.challenge.files:
        if art.size and art.size <= 200_000 and art.kind in ("text", "unknown"):
            data = art.read_bytes(200_000)
            if data:
                blobs.append((f"file:{art.name}", data))
    # Blobs other recon/solvers flagged as encoded.
    for b in ctx.scratch.get("encoded_blobs", []):
        blobs.append(("encoded", b if isinstance(b, bytes) else str(b).encode()))
    # Cap to keep the step bounded.
    return blobs[:200]


def _as_text_for_ciphers(blob: bytes) -> str:
    dec = try_hex(blob)
    if dec and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
        return dec.decode("ascii", "replace")
    return blob.decode("utf-8", "replace")


def _xor_inputs(blob: bytes) -> list[tuple[bytes, str]]:
    inputs = [(blob, "")]
    for fn, tag in ((try_hex, "[hex]"), (try_base64, "[b64]")):
        try:
            dec = fn(blob)
        except Exception:
            dec = None
        if dec and dec != blob and len(dec) >= 4:
            inputs.append((dec, tag))
    return inputs


def _vig_keys(ctx: SolveContext) -> list[str]:
    keys = list(_COMMON_VIG_KEYS)
    for h in ctx.challenge.hints:
        for tok in h.split():
            if tok.isalpha() and 2 <= len(tok) <= 20:
                keys.append(tok.lower())
    return keys


def _format_cribs(flag_format: str | None) -> list[bytes]:
    if not flag_format:
        return []
    head = flag_format.split("{")[0].split("...")[0]
    if head and head.isprintable():
        return [head.encode() + b"{", head.encode()]
    return []


def _scan_brute(ctx, text: str, source: str, conf: float):
    """Scan the output of a brute-force transform and accept a flag only when
    the output looks like a *correct* decryption: either the flag dominates a
    clean line, or the whole output reads as English (a flag embedded in real
    recovered prose). This rejects coincidental `ctf{...}` fragments inside
    otherwise-garbage XOR/cipher output."""
    readable = english_score(text) >= 0.5
    return [c for c in ctx.scan(text, source, conf)
            if readable or _dominant(text, c.value)]


def _dominant(text: str, flag: str, ratio: float = 0.6) -> bool:
    for line in (text.splitlines() or [text]):
        s = line.strip()
        if s and flag in s and all(32 <= ord(ch) < 127 for ch in s):
            if len(flag) / len(s) >= ratio:
                return True
    return False


def _track_plain(current, text, tag):
    sc = english_score(text)
    if sc > 0.55 and (current is None or sc > current[0]):
        return (sc, f"[{tag}] {text[:160]}")
    return current


def _dedupe(cands: list[FlagCandidate]) -> list[FlagCandidate]:
    seen: dict[str, FlagCandidate] = {}
    for c in cands:
        if c.value not in seen or c.confidence > seen[c.value].confidence:
            seen[c.value] = c
    return list(seen.values())
