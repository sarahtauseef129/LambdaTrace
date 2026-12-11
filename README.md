# LambdaTrace

Architecture-aware vulnerability prioritization for AWS Lambda.

LambdaTrace finds the functions, layers and IAM roles in an AWS account, looks up known CVEs for their packages, and builds a graph of how everything connects. It then ranks each finding using architecture context (public exposure, IAM permissions, reachable resources) instead of CVSS alone.

It compares three ranking methods:

- **CVSS only**
- **CVSS + EPSS**
- **Architecture-Aware** (the LambdaTrace score)

> Formerly named LambdaGuard. Some resource names and tags (for example `Project: lambdaguard` in `infra/`) still use the old name.

## Features

- Discovery of Lambda functions, layers and IAM roles with boto3
- CVE lookup for the packages found
- Graph of functions, roles and resources, with paths from a vulnerable package to sensitive data
- Prioritization with the three methods above
- REST API (FastAPI)
- Web dashboard: Overview, Vulnerabilities, Trace, Architecture and Comparison pages
- Experiments: ranking comparison and weight sweep (see `experiments/README.md`)

## Quick start

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m backend.priority.run     # only if priorities.json is missing or the weights changed
python -m backend.api.main
```

On macOS or Linux, activate the environment with `source venv/bin/activate` instead.

Then open http://127.0.0.1:8000 for the dashboard. The interactive API docs are at http://127.0.0.1:8000/docs. Use `--port 9000` to change the port.

The dashboard loads Chart.js from a CDN, so the Comparison chart needs an internet connection. The tables work offline.

## API

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check |
| `GET /functions` | Discovered Lambda functions |
| `GET /layers` | Discovered Lambda layers |
| `GET /vulnerabilities` | Findings, with filtering |
| `GET /vulnerabilities/{cve_id}` | Details for one CVE |
| `GET /priorities` | Scored and ranked findings |
| `GET /graph` | The architecture graph |
| `GET /trace/{cve_id}` | Affected functions, exposure and propagation paths for a CVE |
| `GET /summary` | Overall counts for the dashboard |

## Folders

| Folder | Owner | Purpose |
|--------|-------|---------|
| `infra/` | A | Test Lambda scenarios (SAM), see `infra/SCENARIOS.md` |
| `backend/discovery/` | A | boto3 discovery scripts |
| `backend/vuln_ingest/` | B | CVE lookup |
| `backend/graph/` | B | Graph builder and CVE tracing |
| `backend/priority/` | C | Scoring |
| `backend/api/` | C | API server |
| `frontend/` | C | Dashboard (plain HTML and JS, no build step) |
| `experiments/` | B + C | Evaluation scripts and results |
| `docs/` | All | Report chapters |

## Team

- Member A: Infra and Discovery
- Member B: Vulnerability Data and Graph
- Member C: Prioritization and Dashboard

## Sample data

Mock discovery files are in `backend/discovery/samples/`. Use them if you don't have real discovery output yet.

## Tests

The test runner covers the ingestion, graph, prioritization and API subsystems:

```powershell
python -m backend.run_all_tests
```
