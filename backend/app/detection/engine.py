"""
Detection engine orchestrator.

Iterates over enabled Rule rows, calls the corresponding rule module's
`run(db, rule)` function, deduplicates against existing alerts (so
re-running the pipeline doesn't create endless duplicate alerts for the
same time window), and persists new alerts.
"""

from typing import List

from sqlalchemy import and_
from sqlalchemy.orm import Session

from app.models import Alert, Rule
from app.detection.rules import (
    port_scan,
    brute_force,
    dos,
    lateral_movement,
    data_exfiltration,
)

# Maps Rule.code -> module implementing run(db, rule) -> List[Alert]
RULE_MODULES = {
    port_scan.RULE_CODE: port_scan,
    brute_force.RULE_CODE: brute_force,
    dos.RULE_CODE: dos,
    lateral_movement.RULE_CODE: lateral_movement,
    data_exfiltration.RULE_CODE: data_exfiltration,
}


def _is_duplicate(db: Session, candidate: Alert) -> bool:
    """
    An alert is considered a duplicate if an alert for the same rule,
    src_ip, dst_ip and overlapping first_seen/last_seen window already
    exists. This prevents re-running detection from spamming identical
    alerts for the same underlying traffic window.
    """
    existing = (
        db.query(Alert)
        .filter(
            and_(
                Alert.rule_id == candidate.rule_id,
                Alert.src_ip == candidate.src_ip,
                Alert.dst_ip == candidate.dst_ip,
                Alert.first_seen == candidate.first_seen,
                Alert.last_seen == candidate.last_seen,
            )
        )
        .first()
    )
    return existing is not None


def run_detection(db: Session) -> tuple[int, List[str]]:
    """
    Run all enabled rules. Returns (alerts_created, rule_codes_evaluated).
    """
    rules = db.query(Rule).filter(Rule.enabled.is_(True)).all()
    alerts_created = 0
    evaluated = []

    for rule in rules:
        module = RULE_MODULES.get(rule.code)
        if module is None:
            continue

        evaluated.append(rule.code)
        candidates = module.run(db, rule)

        for candidate in candidates:
            if _is_duplicate(db, candidate):
                continue
            db.add(candidate)
            alerts_created += 1

    db.commit()
    return alerts_created, evaluated
