"""
Dashboard summary statistics API.
"""

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, FlowRecord, Rule, AlertStatus
from app.schemas import (
    DashboardSummary, SeverityCount, RuleCount, TimeseriesPoint, TopIP,
)

router = APIRouter(prefix="/api/stats", tags=["stats"])


@router.get("/summary", response_model=DashboardSummary)
def get_summary(
    db: Session = Depends(get_db),
    timeseries_bucket_minutes: int = Query(60, ge=1, le=1440),
):
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    total_flows = db.query(func.count(FlowRecord.id)).scalar() or 0
    new_alerts = (
        db.query(func.count(Alert.id))
        .filter(Alert.status == AlertStatus.new)
        .scalar()
        or 0
    )

    # By severity
    sev_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    alerts_by_severity = [
        SeverityCount(severity=sev, count=count) for sev, count in sev_rows
    ]

    # By rule
    rule_rows = (
        db.query(Rule.code, Rule.name, func.count(Alert.id))
        .join(Alert, Alert.rule_id == Rule.id)
        .group_by(Rule.code, Rule.name)
        .all()
    )
    alerts_by_rule = [
        RuleCount(rule_code=code, rule_name=name, count=count)
        for code, name, count in rule_rows
    ]

    # Timeseries: alerts created, bucketed by N minutes
    bucket_seconds = timeseries_bucket_minutes * 60
    bucket_expr = func.to_timestamp(
        func.floor(func.extract("epoch", Alert.created_at) / bucket_seconds)
        * bucket_seconds
    )
    ts_rows = (
        db.query(bucket_expr.label("bucket"), func.count(Alert.id))
        .group_by("bucket")
        .order_by("bucket")
        .all()
    )
    alerts_timeseries = [
        TimeseriesPoint(bucket=bucket, count=count) for bucket, count in ts_rows
    ]

    # Top source IPs by alert count
    top_ip_rows = (
        db.query(Alert.src_ip, func.count(Alert.id).label("cnt"))
        .filter(Alert.src_ip.isnot(None))
        .group_by(Alert.src_ip)
        .order_by(func.count(Alert.id).desc())
        .limit(10)
        .all()
    )
    top_source_ips = [TopIP(ip=ip, count=cnt) for ip, cnt in top_ip_rows]

    return DashboardSummary(
        total_alerts=total_alerts,
        total_flows=total_flows,
        alerts_by_severity=alerts_by_severity,
        alerts_by_rule=alerts_by_rule,
        alerts_timeseries=alerts_timeseries,
        top_source_ips=top_source_ips,
        new_alerts=new_alerts,
    )
