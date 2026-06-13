"""
Port Scan detection rule.

Logic: a single source IP connecting to many DISTINCT destination ports
(on possibly different hosts) within a short time window is characteristic
of port scanning (e.g. nmap). This mirrors the CICIDS2017 "PortScan" label.

Severity scales with the number of distinct ports touched.
"""

from datetime import datetime
from typing import List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import FlowRecord, Alert, Rule, Severity, AlertStatus

RULE_CODE = "PORT_SCAN"


def run(db: Session, rule: Rule) -> List[Alert]:
    threshold = int(rule.threshold_primary or 15)  # distinct ports
    window_seconds = rule.threshold_window_seconds or 60

    # Group flows by src_ip + a coarse time bucket (window_seconds), count
    # distinct destination ports touched in that bucket.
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
            bucket.label("bucket"),
            func.count(func.distinct(FlowRecord.dst_port)).label("distinct_ports"),
            func.min(FlowRecord.timestamp).label("first_seen"),
            func.max(FlowRecord.timestamp).label("last_seen"),
            func.array_agg(func.distinct(FlowRecord.dst_ip)).label("dst_ips"),
        )
        .filter(FlowRecord.dst_port.isnot(None))
        .group_by(FlowRecord.src_ip, "bucket")
        .having(func.count(func.distinct(FlowRecord.dst_port)) >= threshold)
        .all()
    )

    alerts = []
    for row in results:
        distinct_ports = row.distinct_ports
        if distinct_ports >= threshold * 3:
            severity = Severity.critical
        elif distinct_ports >= threshold * 2:
            severity = Severity.high
        else:
            severity = Severity.medium

        dst_ips = row.dst_ips or []
        dst_sample = ", ".join(dst_ips[:3]) + ("..." if len(dst_ips) > 3 else "")

        alerts.append(
            Alert(
                rule_id=rule.id,
                severity=severity,
                status=AlertStatus.new,
                src_ip=row.src_ip,
                dst_ip=dst_ips[0] if dst_ips else None,
                dst_port=None,
                title=f"Port scan from {row.src_ip}",
                description=(
                    f"Source {row.src_ip} contacted {distinct_ports} distinct "
                    f"destination ports across {len(dst_ips)} host(s) within a "
                    f"{window_seconds}s window, exceeding the threshold of "
                    f"{threshold}."
                ),
                evidence=(
                    f"distinct_ports={distinct_ports}; "
                    f"window_seconds={window_seconds}; "
                    f"dst_ips_sample=[{dst_sample}]"
                ),
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                created_at=datetime.utcnow(),
            )
        )

    return alerts
