# NOTE: This Dockerfile expects the build context to be the PROJECT ROOT
# (soc-dashboard/), not the backend/ directory, because it needs to copy
# both backend/ and frontend/. docker-compose.yml is configured for this.
#
# If building manually:
#   docker build -f backend/Dockerfile -t soc-backend .

FROM python:3.11-slim

WORKDIR /app

# System deps for psycopg2
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY frontend ./frontend

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
