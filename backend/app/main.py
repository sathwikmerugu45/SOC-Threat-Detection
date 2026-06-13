"""
FastAPI application entrypoint.

On startup:
  - Creates all tables (if they don't exist)
  - Seeds default detection rules

Serves the frontend dashboard as static files at "/" and exposes the API
under "/api/*".
"""

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.database import Base, engine, SessionLocal
from app.detection.seed import seed_rules
from app.routers import alerts, stats, ingest


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create tables + seed rules
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_rules(db)
    finally:
        db.close()
    yield
    # Shutdown: nothing to clean up


app = FastAPI(
    title="SOC Threat Detection Dashboard",
    description=(
        "A rule-based SOC dashboard for ingesting network flow data "
        "(CICIDS2017 format), running threat detection rules, and "
        "triaging the resulting alerts."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# CORS: allow the frontend (served separately or from same origin) to call
# the API. In production, restrict allow_origins to your actual frontend URL.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(alerts.router)
app.include_router(stats.router)
app.include_router(ingest.router)


@app.get("/api/health")
def health_check():
    return {"status": "ok"}


# Serve the frontend dashboard (static files) at the root path.
# This makes the whole app servable from a single FastAPI process,
# which simplifies deployment (one service, not two).
#
# FRONTEND_DIR defaults to "/app/frontend" (the path inside the Docker
# image - see Dockerfile). For local/dev runs outside Docker, set
# FRONTEND_DIR to point at the frontend/ directory on disk.
FRONTEND_DIR = os.getenv("FRONTEND_DIR", "/app/frontend")
if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
