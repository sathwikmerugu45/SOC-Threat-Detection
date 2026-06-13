"""
Alerts API: list, filter, and triage (status update) alerts.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Alert, Rule, Severity, AlertStatus
from app.schemas import AlertOut, AlertListResponse, AlertStatusUpdate

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _to_alert_out(alert: Alert) -> AlertOut:
    return AlertOut(
        id=alert.id,
        rule_id=alert.rule_id,
        rule_code=alert.rule.code if alert.rule else None,
        rule_name=alert.rule.name if alert.rule else None,
        severity=alert.severity,
        status=alert.status,
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        dst_port=alert.dst_port,
        title=alert.title,
        description=alert.description,
        evidence=alert.evidence,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        created_at=alert.created_at,
    )


@router.get("", response_model=AlertListResponse)
def list_alerts(
    db: Session = Depends(get_db),
    severity: Optional[Severity] = Query(None),
    status_: Optional[AlertStatus] = Query(None, alias="status"),
    rule_code: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    query = db.query(Alert).options(joinedload(Alert.rule))

    if severity is not None:
        query = query.filter(Alert.severity == severity)
    if status_ is not None:
        query = query.filter(Alert.status == status_)
    if rule_code is not None:
        query = query.join(Rule).filter(Rule.code == rule_code)
    if src_ip is not None:
        query = query.filter(Alert.src_ip == src_ip)
    if dst_ip is not None:
        query = query.filter(Alert.dst_ip == dst_ip)

    total = query.count()
    items = (
        query.order_by(Alert.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return AlertListResponse(total=total, items=[_to_alert_out(a) for a in items])


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = (
        db.query(Alert)
        .options(joinedload(Alert.rule))
        .filter(Alert.id == alert_id)
        .first()
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _to_alert_out(alert)


@router.patch("/{alert_id}/status", response_model=AlertOut)
def update_alert_status(
    alert_id: int, payload: AlertStatusUpdate, db: Session = Depends(get_db)
):
    alert = (
        db.query(Alert)
        .options(joinedload(Alert.rule))
        .filter(Alert.id == alert_id)
        .first()
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    return _to_alert_out(alert)
