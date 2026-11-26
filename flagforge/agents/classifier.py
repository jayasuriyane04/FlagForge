from __future__ import annotations

from ..models import Category, Classification, ReconReport
from ..utils.logging import get_logger

log = get_logger("agent.classify")


class ClassificationAgent:
    """Assign category scores from reconnaissance evidence. Deterministic by
    default; an optional LLM can refine the ordering but never override strong
    structural evidence (e.g. an ELF header)."""

    def run(self, recon: ReconReport, llm=None) -> Classification:
        scores: dict[Category, float] = {c: 0.0 for c in Category}
        for cat, weight in recon.category_hints().items():
            scores[cat] += weight

        # MISC is a weak baseline so there is always a fallback.
        scores[Category.MISC] += 0.15

        total = sum(scores.values()) or 1.0
        norm = {c: round(v / total, 3) for c, v in scores.items() if v > 0}
        primary = max(norm, key=norm.get) if norm else Category.MISC

        rationale = self._rationale(recon, primary, norm)
        cls = Classification(primary=primary, scores=norm, rationale=rationale, source="heuristic")

        if llm is not None:
            try:
                cls = self._refine_with_llm(cls, recon, llm)
            except Exception as exc:  # LLM is best-effort
                log.warning("LLM classification refinement failed: %s", exc)
        return cls

    def _rationale(self, recon: ReconReport, primary: Category, norm: dict) -> str:
        evidence = [f.summary for f in recon.findings if primary in f.categories]
        top = ", ".join(f"{c.value}={s}" for c, s in sorted(norm.items(), key=lambda kv: -kv[1])[:4])
        ev = "; ".join(evidence[:3]) or "weak signal (defaulting)"
        return f"primary={primary.value} [{top}] because: {ev}"

    def _refine_with_llm(self, cls: Classification, recon: ReconReport, llm) -> Classification:
        summary = "\n".join(f"- {f.artifact}: {f.summary}" for f in recon.findings[:30])
        prompt = (
            "You are a CTF triage assistant. Given these reconnaissance findings, "
            "rank the most likely category from this exact set: "
            "crypto, reverse, hashing, forensics, steganography, web, pwn, misc. "
            "Reply with just the single best category word.\n\n" + summary
        )
        answer = (llm.complete(prompt, max_tokens=10) or "").strip().lower()
        for c in Category:
            if c.value in answer:
                if cls.scores.get(c, 0) >= 0.9 * max(cls.scores.values(), default=0):
                    cls.primary = c
                    cls.source = "heuristic+llm"
                    cls.rationale += f" | LLM agrees/suggests: {c.value}"
                break
        return cls
