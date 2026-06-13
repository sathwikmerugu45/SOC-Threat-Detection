"""
DoS / DDoS detection rule.

Logic: a single destination IP receiving an abnormally high rate of flows
(or abnormally high flow_packets_per_sec) from one or more source IPs in a
short window indicates a denial-of-service condition. Mirrors CICIDS2017's
"DoS Hulk", "DoS GoldenEye", "DDoS" labels.

Two sub-checks:
  1. Volume check: total flow COUNT to a dst_ip in the window exceeds
     threshold (catches many-source DDoS and single-source flooding).
  2. Rate check: any individual flow with flow_packets_per_sec above a high
     watermark (catches single high-rate flows like Slowloris/Hulk).
"""

from datetime import datetime
from typing import List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import FlowRecord, Alert, Rule, Severity, AlertStatus

RULE_CODE = "DOS_DDOS"

# Packets/sec above this on a single flow is treated as a high-rate flood
# indicator regardless of how many distinct sources are involved.
HIGH_PACKET_RATE = 1000.0


def run(db: Session, rule: Rule) -> List[Alert]:
    threshold = int(rule.threshold_primary or 100)  # flows to one dst in window
    window_seconds = rule.threshold_window_seconds or 10

    bucket = func.date_trunc(
        "second",
        func.to_timestamp(
            func.floor(func.extract("epoch", FlowRecord.timestamp) / window_seconds)
            * window_seconds
        ),
    )

    results = (
        db.query(
            FlowRecord.dst_ip,
            bucket.label("bucket"),
            func.count(FlowRecord.id).label("flow_count"),
            func.count(func.distinct(FlowRecord.src_ip)).label("distinct_sources"),
            func.max(FlowRecord.flow_packets_per_sec).label("max_pps"),
            func.min(FlowRecord.timestamp).label("first_seen"),
            func.max(FlowRecord.timestamp).label("last_seen"),
        )
        .group_by(FlowRecord.dst_ip, "bucket")
        .having(
            (func.count(FlowRecord.id) >= threshold)
            | (func.max(FlowRecord.flow_packets_per_sec) >= HIGH_PACKET_RATE)
        )
        .all()
    )

    alerts = []
    for row in results:
        flow_count = row.flow_count
        distinct_sources = row.distinct_sources
        max_pps = row.max_pps or 0

        if distinct_sources > 1 and flow_count >= threshold * 5:
            severity = Severity.critical
            kind = "DDoS"
        elif flow_count >= threshold * 2 or max_pps >= HIGH_PACKET_RATE * 5:
            severity = Severity.high
            kind = "DoS" if distinct_sources <= 1 else "DDoS"
        else:
            severity = Severity.medium
            kind = "DoS" if distinct_sources <= 1 else "DDoS"

        alerts.append(
            Alert(
                rule_id=rule.id,
                severity=severity,
                status=AlertStatus.new,
                src_ip=None if distinct_sources > 1 else None,
                dst_ip=row.dst_ip,
                dst_port=None,
                title=f"Possible {kind} against {row.dst_ip}",
                description=(
                    f"Destination {row.dst_ip} received {flow_count} flows from "
                    f"{distinct_sources} distinct source(s) within a "
                    f"{window_seconds}s window (max packet rate observed: "
                    f"{max_pps:.1f} pkts/s), indicating a possible {kind} "
                    f"condition."
                ),
                evidence=(
                    f"flow_count={flow_count}; distinct_sources={distinct_sources}; "
                    f"max_packets_per_sec={max_pps:.1f}; window_seconds={window_seconds}"
                ),
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                created_at=datetime.utcnow(),
            )
        )

    return alerts
