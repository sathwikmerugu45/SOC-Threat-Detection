"""
Pydantic schemas for API request/response bodies.
"""

from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, ConfigDict

from app.models import Severity, AlertStatus


# ---------- Alerts ----------

class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: int
    rule_code: Optional[str] = None
    rule_name: Optional[str] = None
    severity: Severity
    status: AlertStatus
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    title: str
    description: str
    evidence: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class AlertListResponse(BaseModel):
    total: int
    items: List[AlertOut]


# ---------- Stats ----------

class SeverityCount(BaseModel):
    severity: Severity
    count: int


class RuleCount(BaseModel):
    rule_code: str
    rule_name: str
    count: int


class TimeseriesPoint(BaseModel):
    bucket: datetime
    count: int


class TopIP(BaseModel):
    ip: str
    count: int


class DashboardSummary(BaseModel):
    total_alerts: int
    total_flows: int
    alerts_by_severity: List[SeverityCount]
    alerts_by_rule: List[RuleCount]
    alerts_timeseries: List[TimeseriesPoint]
    top_source_ips: List[TopIP]
    new_alerts: int


# ---------- Ingestion ----------

class IngestResponse(BaseModel):
    filename: str
    rows_ingested: int
    rows_skipped: int


class DetectionRunResponse(BaseModel):
    alerts_created: int
    rules_evaluated: List[str]
