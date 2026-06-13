# SOC Threat Detection Dashboard

A rule-based Security Operations Center (SOC) dashboard that ingests network
flow data (CICIDS2017 format), runs a configurable detection engine against
it, and presents the resulting alerts in a triage-ready dashboard.

Built to demonstrate the core day-to-day workflow of a SOC/Cyber Security
Engineer role: monitor traffic, detect threats, investigate alerts, and
drive incidents through a triage lifecycle.

---

## Architecture

```
┌─────────────────┐      ┌──────────────────────┐      ┌────────────────┐
│  CICIDS2017 CSV  │ ───▶ │   Ingestion Layer    │ ───▶ │   PostgreSQL    │
│  (network flows) │      │  (cicids_loader.py)  │      │  flow_records   │
└─────────────────┘      └──────────────────────┘      └────────┬────────┘
                                                                   │
                                                                   ▼
                                                          ┌──────────────────┐
                                                          │ Detection Engine │
                                                          │  5 rule modules  │
                                                          └────────┬─────────┘
                                                                   │
                                                                   ▼
                                                          ┌──────────────────┐
                                                          │  alerts table    │
                                                          └────────┬─────────┘
                                                                   │
                          ┌────────────────────────────────────────┘
                          ▼
                ┌──────────────────┐       ┌─────────────────────┐
                │   FastAPI REST   │ ◀───▶ │  Dashboard (HTML/JS) │
                │   /api/*         │       │  served by FastAPI  │
                └──────────────────┘       └─────────────────────┘
```

**Stack:** FastAPI + SQLAlchemy + PostgreSQL backend, vanilla HTML/CSS/JS +
Chart.js frontend, single Docker image, docker-compose for local dev.

---

## Detection Rules

Each rule is a self-contained Python module under
`backend/app/detection/rules/`. Rules query `flow_records`, look for a
specific traffic pattern, and emit `Alert` rows with severity, evidence,
and a time window.

| Rule | Code | What it detects | Default threshold |
|---|---|---|---|
| Port Scan | `PORT_SCAN` | One source IP touching many distinct destination ports in a short window | 15 ports / 60s |
| Brute Force | `BRUTE_FORCE` | Repeated short connections to a sensitive port (SSH/FTP/RDP/etc.) | 10 attempts / 60s |
| DoS / DDoS | `DOS_DDOS` | Abnormal flow volume or packet rate to one destination | 100 flows / 10s |
| Lateral Movement | `LATERAL_MOVEMENT` | One internal host hitting many internal hosts on admin ports (SMB/RDP/WinRM/SSH) | 5 hosts / 300s |
| Data Exfiltration | `DATA_EXFILTRATION` | One host sending an abnormally large volume of outbound bytes | 50 MB / 600s |

Rules are stored in the `rules` table and can be enabled/disabled or have
their thresholds tuned via `PATCH /api/rules/{id}` without redeploying code
— this mirrors how real SIEM rule-tuning works (reducing false positives,
adjusting sensitivity per environment).

Re-running detection is idempotent: alerts are deduplicated by
`(rule, src_ip, dst_ip, first_seen, last_seen)`, so repeated runs over the
same data don't create duplicate alerts.

---

## Dataset: CICIDS2017

This project is built against the [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
dataset from the Canadian Institute for Cybersecurity — a widely-used,
labeled network intrusion dataset containing benign traffic plus DoS, DDoS,
PortScan, Brute Force (FTP/SSH-Patator), Botnet, and Infiltration attacks.

The `backend/app/ingestion/cicids_loader.py` module normalizes the dataset's
known quirks:
- Column headers with leading/trailing spaces (`" Flow Duration"`)
- Inconsistent header names across the 8 daily CSV files
- `M/D/YYYY H:MM` timestamps with no leading zeros (e.g. `7/5/2017 9:05` = July 5th)
- `Infinity` / `NaN` string values in numeric columns

### Getting the dataset

1. Download `MachineLearningCSV.zip` from the [official CIC site](https://www.unb.ca/cic/datasets/ids-2017.html)
   or the [Kaggle mirror](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset).
2. Unzip the daily CSVs (e.g. `Wednesday-workingHours.pcap_ISCX.csv`) into `data/`.
3. Upload via the dashboard's "Upload CSV" button, or via:
   ```bash
   curl -X POST http://localhost:8000/api/ingest \
     -F "file=@data/Wednesday-workingHours.pcap_ISCX.csv"
   ```
4. Click "Run Detection" in the dashboard (or `POST /api/detect`).

A small synthetic CSV (`data/synthetic_test_data.csv`) matching the same
schema is included for quick smoke-testing without downloading the full
dataset — it contains one embedded example of each attack type.

---

## Database Migrations (Alembic)

Tables are also auto-created on app startup via `Base.metadata.create_all`
(convenient for local/demo use), but Alembic migrations are included for a
proper production workflow:

```bash
cd backend
DATABASE_URL="postgresql://soc_user:soc_pass@localhost:5432/soc_dashboard" \
  alembic upgrade head
```

To generate a new migration after changing `app/models.py`:

```bash
DATABASE_URL="..." alembic revision --autogenerate -m "describe your change"
```

---

## Running Locally (Docker)

```bash
docker-compose up --build
```

Then open **http://localhost:8000** — the dashboard, API, and interactive
API docs (`/docs`) are all served from this one URL.

To reset the database: `docker-compose down -v` (removes the Postgres
volume).

---

## Running Locally (without Docker)

Requires Python 3.11+ and a local PostgreSQL instance.

```bash
# 1. Create the database
psql -c "CREATE USER soc_user WITH PASSWORD 'soc_pass';"
psql -c "CREATE DATABASE soc_dashboard OWNER soc_user;"

# 2. Install dependencies
cd backend
pip install -r requirements.txt

# 3. Run the API (also serves the frontend)
DATABASE_URL="postgresql://soc_user:soc_pass@localhost:5432/soc_dashboard" \
FRONTEND_DIR="../frontend" \
uvicorn app.main:app --reload --port 8000
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/ingest` | Upload a CICIDS2017 CSV; rows are normalized and stored |
| `POST` | `/api/detect` | Run all enabled detection rules against stored flows |
| `GET` | `/api/alerts` | List alerts (filter by `severity`, `status`, `rule_code`, `src_ip`, `dst_ip`; paginated) |
| `GET` | `/api/alerts/{id}` | Get full alert detail including evidence |
| `PATCH` | `/api/alerts/{id}/status` | Update triage status (`new` / `investigating` / `resolved` / `false_positive`) |
| `GET` | `/api/stats/summary` | Dashboard summary: totals, severity breakdown, timeseries, top source IPs |
| `GET` | `/api/rules` | List detection rules and their current config |
| `PATCH` | `/api/rules/{id}` | Enable/disable a rule or update its thresholds |
| `GET` | `/api/health` | Health check |

Full interactive docs (Swagger UI) at `/docs` once the server is running.

---

## Deploying to Production (Render)

This repo includes a `render.yaml` Blueprint that provisions a managed
Postgres database and deploys the FastAPI app (which also serves the
frontend) as a single Docker web service.

1. Push this repository to GitHub.
2. In the [Render dashboard](https://dashboard.render.com), click
   **New → Blueprint** and select this repo.
3. Render reads `render.yaml`, provisions `soc-dashboard-db` (Postgres) and
   `soc-dashboard` (web service), and wires `DATABASE_URL` automatically.
4. Once deployed, your dashboard is live at the URL Render assigns
   (e.g. `https://soc-dashboard.onrender.com`).

**Notes for the free tier:**
- Free Postgres instances on Render expire after a fixed period — for a
  portfolio project this is fine, but be aware the data isn't permanent.
- The free web service spins down when idle and takes ~30s to wake on the
  next request — mention this if demoing live in an interview.

### Alternative: Railway / Fly.io / any Docker host

The app is a single Docker image (`backend/Dockerfile`, built with the
project root as context) plus a Postgres database. Any platform that can run
a Dockerfile and provide a `DATABASE_URL` env var will work the same way.

---

## Project Structure

```
soc-dashboard/
├── docker-compose.yml
├── render.yaml
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py              # FastAPI app, mounts frontend + routers
│       ├── database.py          # SQLAlchemy engine/session
│       ├── models.py            # FlowRecord, Alert, Rule ORM models
│       ├── schemas.py           # Pydantic request/response models
│       ├── routers/
│       │   ├── alerts.py        # list/get/triage alerts
│       │   ├── stats.py         # dashboard summary stats
│       │   └── ingest.py        # CSV upload, detection trigger, rule config
│       ├── ingestion/
│       │   └── cicids_loader.py # CICIDS2017 CSV normalization + load
│       └── detection/
│           ├── engine.py        # orchestrates rule execution + dedup
│           ├── seed.py          # seeds default rules on startup
│           └── rules/
│               ├── port_scan.py
│               ├── brute_force.py
│               ├── dos.py
│               ├── lateral_movement.py
│               └── data_exfiltration.py
├── frontend/
│   ├── index.html
│   ├── css/style.css
│   └── js/
│       ├── dashboard.js         # summary cards, charts, upload, detect
│       └── alerts.js            # alert table, filters, triage modal
├── data/
│   └── synthetic_test_data.csv  # small test dataset (one of each attack)
└── scripts/
    └── generate_test_data.py    # generates the synthetic test dataset
```

---

## Talking Points for Interviews

- **Why rule-based detection?** It's explainable and tunable — every alert
  has a documented "why" (the `evidence` field), which matters for analyst
  trust and for tuning false-positive rates, unlike opaque ML scores.
- **Why these 5 rules?** They map to the most common attack stages
  (recon → initial access → impact → lateral movement → exfiltration),
  giving end-to-end "cyber kill chain" coverage.
- **Idempotent detection / dedup logic** mirrors how real SIEMs avoid
  alert fatigue from re-processing the same data.
- **Schema design choices**: flow-level storage (not raw packets) keeps the
  dataset small and queries fast, consistent with how CICFlowMeter / NetFlow
  based detection works in production.
- **Extensibility**: adding a new rule = one new module + one row in
  `seed.py`'s `DEFAULT_RULES` — the engine picks it up automatically.
