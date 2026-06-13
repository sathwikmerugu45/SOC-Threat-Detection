"""
Ingestion API: upload CICIDS2017 CSVs, trigger the detection pipeline,
and view/manage rules.
"""

import os
import shutil
import tempfile

from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Rule
from app.schemas import IngestResponse, DetectionRunResponse
from app.ingestion.cicids_loader import load_cicids_csv
from app.detection.engine import run_detection

router = APIRouter(prefix="/api", tags=["ingestion"])

MAX_UPLOAD_ROWS = int(os.getenv("MAX_UPLOAD_ROWS", "200000"))


@router.post("/ingest", response_model=IngestResponse)
def ingest_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported")

    with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = tmp.name

    try:
        ingested, skipped = load_cicids_csv(
            db, tmp_path, max_rows=MAX_UPLOAD_ROWS
        )
    finally:
        os.unlink(tmp_path)

    return IngestResponse(
        filename=file.filename, rows_ingested=ingested, rows_skipped=skipped
    )


@router.post("/detect", response_model=DetectionRunResponse)
def run_detection_pipeline(db: Session = Depends(get_db)):
    created, evaluated = run_detection(db)
    return DetectionRunResponse(alerts_created=created, rules_evaluated=evaluated)


@router.get("/rules")
def list_rules(db: Session = Depends(get_db)):
    rules = db.query(Rule).all()
    return [
        {
            "id": r.id,
            "code": r.code,
            "name": r.name,
            "description": r.description,
            "default_severity": r.default_severity,
            "enabled": r.enabled,
            "threshold_primary": r.threshold_primary,
            "threshold_window_seconds": r.threshold_window_seconds,
        }
        for r in rules
    ]


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: int, payload: dict, db: Session = Depends(get_db)):
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")

    if "enabled" in payload:
        rule.enabled = bool(payload["enabled"])
    if "threshold_primary" in payload:
        rule.threshold_primary = float(payload["threshold_primary"])
    if "threshold_window_seconds" in payload:
        rule.threshold_window_seconds = int(payload["threshold_window_seconds"])

    db.commit()
    db.refresh(rule)
    return {
        "id": rule.id,
        "code": rule.code,
        "enabled": rule.enabled,
        "threshold_primary": rule.threshold_primary,
        "threshold_window_seconds": rule.threshold_window_seconds,
    }
