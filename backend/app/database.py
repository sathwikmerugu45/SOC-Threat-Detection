"""
Database connection and session management.

Reads connection settings from environment variables so the same code
works locally (docker-compose), and in any cloud deployment (Render,
Railway, etc.) where DATABASE_URL is injected as an env var.
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# Default matches docker-compose service "db". Override via env var in prod.
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://soc_user:soc_pass@db:5432/soc_dashboard",
)

# pool_pre_ping avoids "stale connection" errors on cloud Postgres
# instances that close idle connections.
engine = create_engine(DATABASE_URL, pool_pre_ping=True)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency that yields a DB session and ensures it closes."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
