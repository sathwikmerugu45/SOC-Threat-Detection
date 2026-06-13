"""
Brute Force detection rule.

Logic: repeated short-lived connection attempts from the same source IP to
the same destination IP+port (typically SSH=22, FTP=21, RDP=3389) within a
short window indicates credential brute-forcing. This mirrors CICIDS2017's
"FTP-Patator" / "SSH-Patator" labels.

We flag (src_ip, dst_ip, dst_port) triples with an unusually high count of
short-duration flows in the configured window.
"""

from datetime import datetime
from typing import List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import FlowRecord, Alert, Rule, Severity, AlertStatus

RULE_CODE = "BRUTE_FORCE"

# Ports commonly targeted by credential brute-forcing
SENSITIVE_PORTS = {21, 22, 23, 25, 3389, 5900, 1433, 3306}

# A flow shorter than this (microseconds) is considered a "quick attempt"
# (e.g. failed auth handshake) rather than a real session.
SHORT_FLOW_DURATION_US = 3_000_000  # 3 seconds


def run(db: Session, rule: Rule) -> List[Alert]:
    threshold = int(rule.threshold_primary or 10)  # attempts
    window_seconds = rule.threshold_window_seconds or 60

    bucket = func.date_trunc(
        "second",
        func.to_timestamp(
            func.floor(func.extract("epoch", FlowRecord.timestamp) / window_seconds)
            * window_seconds
        ),
    )

    results = (
        db.query(
            FlowRecord.src_ip,
            FlowRecord.dst_ip,
            FlowRecord.dst_port,
            bucket.label("bucket"),
            func.count(FlowRecord.id).label("attempts"),
            func.min(FlowRecord.timestamp).label("first_seen"),
            func.max(FlowRecord.timestamp).label("last_seen"),
        )
        .filter(FlowRecord.dst_port.in_(SENSITIVE_PORTS))
        .filter(
            (FlowRecord.flow_duration.is_(None))
            | (FlowRecord.flow_duration <= SHORT_FLOW_DURATION_US)
        )
        .group_by(FlowRecord.src_ip, FlowRecord.dst_ip, FlowRecord.dst_port, "bucket")
        .having(func.count(FlowRecord.id) >= threshold)
        .all()
    )

    alerts = []
    for row in results:
        attempts = row.attempts
        if attempts >= threshold * 5:
            severity = Severity.critical
        elif attempts >= threshold * 2:
            severity = Severity.high
        else:
            severity = Severity.medium

        service = _port_name(row.dst_port)

        alerts.append(
            Alert(
                rule_id=rule.id,
                severity=severity,
                status=AlertStatus.new,
                src_ip=row.src_ip,
                dst_ip=row.dst_ip,
                dst_port=row.dst_port,
                title=f"Possible brute force on {service} ({row.dst_ip}:{row.dst_port})",
                description=(
                    f"Source {row.src_ip} made {attempts} short-lived connection "
                    f"attempts to {row.dst_ip}:{row.dst_port} ({service}) within "
                    f"a {window_seconds}s window, exceeding the threshold of "
                    f"{threshold}."
                ),
                evidence=(
                    f"attempts={attempts}; window_seconds={window_seconds}; "
                    f"service={service}"
                ),
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                created_at=datetime.utcnow(),
            )
        )

    return alerts


def _port_name(port: int) -> str:
    names = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        3389: "RDP", 5900: "VNC", 1433: "MSSQL", 3306: "MySQL",
    }
    return names.get(port, f"port {port}")
