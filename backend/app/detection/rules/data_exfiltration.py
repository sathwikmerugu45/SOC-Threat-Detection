"""
Data Exfiltration detection rule.

Logic: a single internal host sending an abnormally large volume of bytes
to an external (or any) destination within a window suggests data
exfiltration or botnet C2 upload activity. Mirrors CICIDS2017's "Botnet"
and parts of the "Infiltration" label.

We sum `total_length_fwd_packets` (bytes sent FROM the source, i.e.
outbound) per (src_ip, dst_ip) per window and flag totals exceeding a
threshold.
"""

from datetime import datetime
from typing import List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import FlowRecord, Alert, Rule, Severity, AlertStatus

RULE_CODE = "DATA_EXFILTRATION"


def run(db: Session, rule: Rule) -> List[Alert]:
    # Threshold in bytes. Default: 50 MB in the window.
    threshold = float(rule.threshold_primary or 50_000_000)
    window_seconds = rule.threshold_window_seconds or 600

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
            bucket.label("bucket"),
            func.sum(FlowRecord.total_length_fwd_packets).label("total_bytes"),
            func.count(FlowRecord.id).label("flow_count"),
            func.min(FlowRecord.timestamp).label("first_seen"),
            func.max(FlowRecord.timestamp).label("last_seen"),
        )
        .filter(FlowRecord.total_length_fwd_packets.isnot(None))
        .group_by(FlowRecord.src_ip, FlowRecord.dst_ip, "bucket")
        .having(func.sum(FlowRecord.total_length_fwd_packets) >= threshold)
        .all()
    )

    alerts = []
    for row in results:
        total_bytes = row.total_bytes or 0
        mb = total_bytes / 1_000_000

        if total_bytes >= threshold * 4:
            severity = Severity.critical
        elif total_bytes >= threshold * 2:
            severity = Severity.high
        else:
            severity = Severity.medium

        alerts.append(
            Alert(
                rule_id=rule.id,
                severity=severity,
                status=AlertStatus.new,
                src_ip=row.src_ip,
                dst_ip=row.dst_ip,
                dst_port=None,
                title=f"Possible data exfiltration from {row.src_ip}",
                description=(
                    f"Host {row.src_ip} sent {mb:.1f} MB to {row.dst_ip} across "
                    f"{row.flow_count} flow(s) within a {window_seconds}s window, "
                    f"exceeding the threshold of {threshold / 1_000_000:.1f} MB."
                ),
                evidence=(
                    f"total_bytes={total_bytes:.0f}; flow_count={row.flow_count}; "
                    f"window_seconds={window_seconds}"
                ),
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                created_at=datetime.utcnow(),
            )
        )

    return alerts
