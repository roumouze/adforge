"""Risk scoring and grade calculation for ADForge audit findings."""

from __future__ import annotations

from adforge.audit.models import Finding, ScoreBreakdown
from adforge.config import ScoringConfig

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def score_findings(
    findings: list[Finding], scoring_cfg: ScoringConfig
) -> tuple[list[Finding], ScoreBreakdown]:
    """Compute per-finding risk deductions, sort findings by risk, and produce global 0-100 score + A-F grade."""
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_deduction = 0.0

    scored: list[Finding] = []
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        base_weight = float(scoring_cfg.severity_weights.get(f.severity, 0))
        obj_count = max(1, len(f.affected_objects))
        multiplier = min(
            1.0 + scoring_cfg.per_object_penalty_factor * (obj_count - 1),
            scoring_cfg.max_finding_penalty_multiplier,
        )
        deduction = round(base_weight * multiplier, 2)
        total_deduction += deduction
        scored.append(f.model_copy(update={"risk_deduction": deduction}))

    scored.sort(
        key=lambda item: (
            -item.risk_deduction,
            SEVERITY_ORDER.get(item.severity, 99),
            item.id,
        )
    )

    raw_score = int(round(max(0.0, min(100.0, scoring_cfg.base_score - total_deduction))))

    grade: str = "F"
    for letter in ("A", "B", "C", "D", "F"):
        threshold = scoring_cfg.grade_thresholds.get(letter, 0)
        if raw_score >= threshold:
            grade = letter
            break

    breakdown = ScoreBreakdown(
        score=raw_score,
        grade=grade,  # type: ignore[arg-type]
        total_deduction=round(total_deduction, 2),
        counts_by_severity=counts,
    )
    return scored, breakdown
