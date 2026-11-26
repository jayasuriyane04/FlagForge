"""Tests for flag detection and the verifier's false-positive guards."""
from flagforge.utils.flags import (
    find_flags, has_known_prefix, clean_body, build_user_regex,
)
from flagforge.models import FlagCandidate
from flagforge.agents.verifier import VerificationAgent


def test_find_flags_basic():
    assert "flag{hello_world}" in find_flags("junk flag{hello_world} junk")


def test_find_flags_rejects_control_bytes():
    # XOR garbage with a control char inside the braces must not match.
    assert find_flags("CTF{AB\x04CD}") == []


def test_known_prefix_and_clean_body():
    assert has_known_prefix("flag{abc}")
    assert not has_known_prefix("iodj{abc}")          # ciphertext-looking
    assert clean_body("flag{et_tu_brute}")
    assert not clean_body("ctf{o}")                   # body too short


def test_verifier_requires_known_prefix_without_format():
    v = VerificationAgent()
    cands = [
        FlagCandidate("iodj{hw_wx}", "misc", 0.9, evidence="x"),     # unknown prefix
        FlagCandidate("flag{real_one_here}", "crypto", 0.9, evidence="x"),
    ]
    ranked = v.verify(cands)
    best = v.best_verified(ranked)
    assert best is not None
    assert best.value == "flag{real_one_here}"


def test_verifier_user_format_is_strict():
    v = VerificationAgent()
    # Generic word{...} must NOT satisfy a specific user format.
    cands = [FlagCandidate("iodj{abc}", "misc", 0.9, evidence="x")]
    ranked = v.verify(cands, flag_format="flag{...}")
    assert v.best_verified(ranked) is None


def test_verifier_oracle_hash():
    import hashlib
    v = VerificationAgent()
    secret = "flag{oracle}"
    h = hashlib.sha256(secret.encode()).hexdigest()
    cands = [FlagCandidate(secret, "misc", 0.5, evidence="x"),
             FlagCandidate("flag{decoy}", "misc", 0.9, evidence="x")]
    ranked = v.verify(cands, verify_sha256=h)
    best = v.best_verified(ranked)
    assert best and best.value == secret


def test_carried_proof_stays_verified():
    v = VerificationAgent()
    cands = [FlagCandidate("password123", "hashing:md5-crack", 0.85,
                           verified=True, evidence="md5 proof")]
    ranked = v.verify(cands)
    assert v.best_verified(ranked).value == "password123"
