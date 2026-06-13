"""
Lateral Movement detection rule.

Logic: a single internal host connecting to MANY OTHER internal hosts on
admin/management ports (SMB=445, RDP=3389, WinRM=5985/5986, SSH=22) within
a short window suggests an attacker pivoting through the network after an
initial compromise. Mirrors CICIDS2017's "Infiltration" label behavior.

We restrict to RFC1918 private address ranges for both src and dst, since
lateral movement is inherently an internal-to-internal pattern.
"""

from datetime import datetime
from typing import List

from sqlalchemy import func, and_, or_
from sqlalchemy.orm import Session

from app.models import FlowRecord, Alert, Rule, Severity, AlertStatus

RULE_CODE = "LATERAL_MOVEMENT"

ADMIN_PORTS = {445, 3389, 5985, 5986, 22, 135, 139}


def _is_private_ip_filter(column):
    """SQL filter approximating RFC1918 private ranges via string prefixes."""
    return or_(
        column.like("10.%"),
        column.like("192.168.%"),
        column.like("172.16.%"), column.like("172.17.%"),
        column.like("172.18.%"), column.like("172.19.%"),
        column.like("172.2_.%"), column.like("172.3_.%"),
    )


def run(db: Session, rule: Rule) -> List[Alert]:
    threshold = int(rule.threshold_primary or 5)  # distinct internal dst hosts
    window_seconds = rule.threshold_window_seconds or 300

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
            func.count(func.distinct(FlowRecord.dst_ip)).label("distinct_hosts"),
            func.array_agg(func.distinct(FlowRecord.dst_ip)).label("dst_ips"),
            func.array_agg(func.distinct(FlowRecord.dst_port)).label("dst_ports"),
            func.min(FlowRecord.timestamp).label("first_seen"),
            func.max(FlowRecord.timestamp).label("last_seen"),
        )
        .filter(_is_private_ip_filter(FlowRecord.src_ip))
        .filter(_is_private_ip_filter(FlowRecord.dst_ip))
        .filter(FlowRecord.dst_port.in_(ADMIN_PORTS))
        .group_by(FlowRecord.src_ip, "bucket")
        .having(func.count(func.distinct(FlowRecord.dst_ip)) >= threshold)
        .all()
    )

    alerts = []
    for row in results:
        distinct_hosts = row.distinct_hosts
        if distinct_hosts >= threshold * 3:
            severity = Severity.critical
        elif distinct_hosts >= threshold * 2:
            severity = Severity.high
        else:
            severity = Severity.medium

        dst_ips = row.dst_ips or []
        dst_ports = sorted(set(p for p in (row.dst_ports or []) if p is not None))
        dst_sample = ", ".join(dst_ips[:5]) + ("..." if len(dst_ips) > 5 else "")

        alerts.append(
            Alert(
                rule_id=rule.id,
                severity=severity,
                status=AlertStatus.new,
                src_ip=row.src_ip,
                dst_ip=dst_ips[0] if dst_ips else None,
                dst_port=dst_ports[0] if dst_ports else None,
                title=f"Possible lateral movement from {row.src_ip}",
                description=(
                    f"Internal host {row.src_ip} connected to {distinct_hosts} "
                    f"other internal hosts on administrative ports "
                    f"({', '.join(str(p) for p in dst_ports)}) within a "
                    f"{window_seconds}s window, exceeding the threshold of "
                    f"{threshold}."
                ),
                evidence=(
                    f"distinct_internal_hosts={distinct_hosts}; "
                    f"admin_ports_seen=[{', '.join(str(p) for p in dst_ports)}]; "
                    f"window_seconds={window_seconds}; dst_ips_sample=[{dst_sample}]"
                ),
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                created_at=datetime.utcnow(),
            )
        )

    return alerts
