from __future__ import annotations

import hashlib

from ..models import FlagCandidate
from ..utils.flags import (
    build_flag_regex,
    build_user_regex,
    clean_body,
    has_known_prefix,
    plausibility,
)
from ..utils.logging import get_logger

log = get_logger("agent.verify")


class VerificationAgent:
    """Decide which candidates are trustworthy. A flag is only ever reported
    when backed by real evidence — never invented.

    Verification tiers (strongest first):
      1. Oracle match: sha256(candidate) == a user-supplied flag hash.
      2. Cryptographic proof carried by the candidate (e.g. a cracked hash).
      3. User supplied a flag format and the candidate is a full match.
      4. No user format, but the candidate has a *known* CTF wrapper prefix
         (flag/ctf/pico/…) AND a clean, sufficiently long body.

    A generic `word{...}` with an unknown prefix (e.g. ciphertext that happens
    to look wrapped) is kept as an UNVERIFIED candidate, never auto-reported.
    """

    def verify(
        self,
        candidates: list[FlagCandidate],
        flag_format: str | None = None,
        verify_sha256: str | None = None,
    ) -> list[FlagCandidate]:
        rx = build_flag_regex(flag_format)
        user_rx = build_user_regex(flag_format) if flag_format else None
        for c in candidates:
            basis = []
            val = c.value.strip()
            if verify_sha256 and hashlib.sha256(c.value.encode()).hexdigest() == verify_sha256.lower():
                c.verified, c.confidence = True, 1.0
                basis.append("oracle:sha256-match")
            elif c.verified:
                basis.append("proof:carried")                 # e.g. hash crack
            elif user_rx and user_rx.fullmatch(val) and c.evidence:
                c.verified = True
                c.confidence = max(c.confidence, 0.9)
                basis.append("user-format-match")
            elif has_known_prefix(val) and clean_body(val) and c.evidence:
                c.verified = True
                c.confidence = max(c.confidence, 0.85)
                basis.append("known-prefix+clean-body")
            elif rx.search(val) and c.evidence:
                basis.append("unverified:format-shape")       # looks flaggy, not trusted
            if basis and not c.evidence.startswith("["):
                c.evidence = f"[{','.join(basis)}] {c.evidence}"
        return self.rank(candidates, flag_format)

    @staticmethod
    def rank(candidates: list[FlagCandidate], flag_format: str | None = None) -> list[FlagCandidate]:
        return sorted(
            candidates,
            key=lambda c: (c.verified, c.confidence, plausibility(c.value, flag_format)),
            reverse=True,
        )

    @staticmethod
    def best_verified(candidates: list[FlagCandidate]) -> FlagCandidate | None:
        verified = [c for c in candidates if c.verified]
        if not verified:
            return None
        return max(verified, key=lambda c: c.confidence)
