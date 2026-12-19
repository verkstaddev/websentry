"""Category scores and letter grades."""

from __future__ import annotations

from typing import Any, Optional

from .models import SEVERITY_PENALTY, Finding

CATEGORY_WEIGHTS = {"transport": 0.30, "headers": 0.40, "cookies": 0.20, "content": 0.10}
CATEGORY_ORDER = ("transport", "headers", "cookies", "content")
_LETTER_ORDER = "FDCBA"


def letter_grade(score: int) -> str:
    """Map a 0-100 score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def grade_worse_than(grade: str, minimum: str) -> bool:
    """Return True when ``grade`` is lower than ``minimum`` (A is the best)."""
    return _LETTER_ORDER.index(grade) < _LETTER_ORDER.index(minimum)


def category_score(findings: list[Finding], category: str) -> int:
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings if f.category == category)
    return max(0, 100 - penalty)


def calculate_grades(
    findings: list[Finding], notes: Optional[dict[str, str]] = None
) -> dict[str, Any]:
    """Compute per-category scores and the weighted overall grade."""
    notes = notes or {}
    categories: dict[str, dict[str, Any]] = {}
    weighted = 0.0
    for category in CATEGORY_ORDER:
        score = category_score(findings, category)
        weighted += score * CATEGORY_WEIGHTS[category]
        categories[category] = {
            "score": score,
            "letter": letter_grade(score),
            "note": notes.get(category, ""),
        }
    overall_score = min(100, int(weighted + 0.5))
    # A site without trusted HTTPS cannot score above its transport cap.
    cap = 100
    for finding in findings:
        if finding.check_id in ("WS-TLS-001", "WS-TLS-005"):
            cap = min(cap, 50)  # plain HTTP or downgrade: overall F
        elif finding.check_id == "WS-TLS-002":
            cap = min(cap, 75)  # untrusted certificate: overall C at best
    overall_score = min(overall_score, cap)
    return {
        "overall": {"score": overall_score, "letter": letter_grade(overall_score)},
        "categories": categories,
    }
