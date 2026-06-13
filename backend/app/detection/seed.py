"""
Seed default detection rules into the database on first startup.
"""

from sqlalchemy.orm import Session

from app.models import Rule, Severity
from app.detection.rules import (
    port_scan,
    brute_force,
    dos,
    lateral_movement,
    data_exfiltration,
)


DEFAULT_RULES = [
    dict(
        code=port_scan.RULE_CODE,
        name="Port Scan Detection",
        description=(
            "Flags a source IP that contacts an unusually high number of "
            "distinct destination ports within a short time window, "
            "indicative of reconnaissance/scanning activity (e.g. nmap)."
        ),
        default_severity=Severity.medium,
        threshold_primary=15,
        threshold_window_seconds=60,
    ),
    dict(
        code=brute_force.RULE_CODE,
        name="Brute Force Login Attempts",
        description=(
            "Flags repeated short-lived connection attempts from one "
            "source IP to a sensitive service port (SSH, FTP, RDP, etc.), "
            "indicative of credential brute-forcing."
        ),
        default_severity=Severity.medium,
        threshold_primary=10,
        threshold_window_seconds=60,
    ),
    dict(
        code=dos.RULE_CODE,
        name="DoS / DDoS Detection",
        description=(
            "Flags a destination IP receiving an abnormally high volume "
            "or rate of flows within a short window, indicative of a "
            "denial-of-service condition."
        ),
        default_severity=Severity.high,
        threshold_primary=100,
        threshold_window_seconds=10,
    ),
    dict(
        code=lateral_movement.RULE_CODE,
        name="Lateral Movement Detection",
        description=(
            "Flags an internal host connecting to many other internal "
            "hosts on administrative ports (SMB, RDP, WinRM, SSH) within "
            "a window, indicative of post-compromise pivoting."
        ),
        default_severity=Severity.high,
        threshold_primary=5,
        threshold_window_seconds=300,
    ),
    dict(
        code=data_exfiltration.RULE_CODE,
        name="Data Exfiltration Detection",
        description=(
            "Flags a host sending an abnormally large volume of outbound "
            "bytes to a single destination within a window, indicative of "
            "data exfiltration or C2 upload activity."
        ),
        default_severity=Severity.high,
        threshold_primary=50_000_000,  # 50 MB
        threshold_window_seconds=600,
    ),
]


def seed_rules(db: Session) -> None:
    for rule_def in DEFAULT_RULES:
        existing = db.query(Rule).filter(Rule.code == rule_def["code"]).first()
        if existing is None:
            db.add(Rule(enabled=True, **rule_def))
    db.commit()
