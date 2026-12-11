# CEHpoint — Agentic SOC Triage Console

An installable, local-first Security Operations Center (SOC) triage console that uses an AI investigation agent and a local Large Language Model (LLM) to assist security analysts in investigating suspicious activity.

CEHpoint combines security event ingestion, rule-based alert detection, AI-assisted investigation, evidence collection and analyst-driven case management in one web application.

**Human review is required. The application does not automatically respond to or remediate security incidents.**

---

## 1. Project Overview
## 📸 Application Screenshots

### 1. SOC Dashboard
![CEHpoint Dashboard](screenshots/dashboard.png)

### 2. Alert Details
![Alert Details](screenshots/alert-details.png)

### 3. Raw Security Evidence
![Raw Evidence](screenshots/raw-evidence.png)

### 4. Case Investigation
![Case Investigation](screenshots/case-investigation.png)
### Key Objectives

- Automate initial security alert investigation.
- Reduce manual effort during SOC triage.
- Provide evidence-backed AI investigation.
- Keep LLM inference local using Ollama.
- Maintain investigation traces for analyst review.
- Provide a simple case management interface.
- Require human approval for security decisions.

---

## 2. Key Features

### Security Event Management
- Synthetic Linux and Windows security event generation.
- JSON Lines event ingestion.
- SQLite-based event storage.
- Rule-based security alert detection.
- Linked evidence records.

### Agentic AI Investigation
- Local LLM integration using Ollama.
- Automated alert investigation.
- Read-only investigation tools.
- Log searching and evidence retrieval.
- Local demonstration IP intelligence checks.
- Process-tree lookup where applicable.
- Historical case searching.
- AI-generated investigation summaries.

### Case Management
- Case assignment.
- Case status management.
- Analyst comments.
- Audit history.
- Closure reasons.
- Alert-to-case association.

### Investigation Traceability
- Agent execution history.
- Tool-call records.
- Tool results.
- Investigation duration.
- Token usage metadata.
- Investigation status.

### Reporting
- Daily PDF reports.
- Security alert summaries.
- Case information.
- Investigation results.

### Security
- Analyst authentication.
- PBKDF2-HMAC-SHA256 password hashing.
- Signed session cookies.
- CSRF protection.
- Login rate limiting.
- Authenticated API access.
- Read-only database access for investigation tools.

---

## 3. Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend Framework | FastAPI |
| Database | SQLite |
| AI Model Runtime | Ollama |
| Local LLM | Qwen 2.5 1.5B |
| Frontend | HTML, CSS |
| Containerization | Docker |
| Container Orchestration | Docker Compose |
| Authentication | PBKDF2-HMAC-SHA256 |
| API Documentation | FastAPI / OpenAPI |
| Operating Environment | Windows with Docker Desktop |

---

## 4. System Architecture

The application follows a modular architecture.

```text
              Security Event Sources
                       |
                       v
              Event Generation
                       |
                       v
                Event Ingestion
                       |
                       v
                 SQLite Database
                       |
                       v
              Detection Engine
                       |
                       v
                  Alert Queue
                       |
                       v
              AI Investigation Agent
                       |
             +---------+---------+
             |         |         |
             v         v         v
          Log Search  IP Intel  Process Tree
             |         |         |
             +---------+---------+
                       |
                       v
                Local Ollama LLM
                       |
                       v
              Investigation Results
                       |
                       v
               Analyst Web Console
                       |
              +--------+--------+
              |        |        |
              v        v        v
            Cases   Comments  Reports
```

The AI agent uses predefined read-only tools to gather evidence. It does not execute remediation commands or make changes to the monitored environment.

---

## 5. Project Structure

```text
cehpoint-soc-triage/
│
├── app/
│   ├── agent.py
│   ├── auth.py
│   ├── db.py
│   ├── detection.py
│   ├── llm.py
│   ├── main.py
│   ├── tools.py
│   └── __init__.py
│
├── scripts/
│   ├── generate_events.py
│   ├── generate_cehpoint_credentials.py
│   └── ingest_events.py
│
├── screenshots/
│   ├── dashboard.png
│   ├── alert-details.png
│   ├── raw-evidence.png
│   └── case-investigation.png
│
├── Dockerfile
├── compose.yaml
├── requirements.txt
├── .dockerignore
├── .gitignore
└── README.md

The `data/` directory and `.env` file are created locally during setup.
They are excluded from version control to prevent committing generated
runtime data and sensitive configuration.

Backup files and temporary test artifacts are omitted from this simplified structure.

---

## 6. Installation and Deployment

### Prerequisites

- Windows 10/11 or compatible operating system.
- Python 3.13.
- Docker Desktop with Docker Compose.
- Ollama.
- At least 8 GB RAM recommended for this prototype.

### Step 1: Clone the Repository

```powershell
git clone https://github.com/faizurdev/cehpoint-soc-triage.git
cd cehpoint-soc-triage
```

### Step 2: Install and Configure Ollama

Install Ollama and download the required model:

```powershell
ollama pull qwen2.5:1.5b
```

Verify the model:

```powershell
ollama list
```

Make sure Ollama is running on your host machine.

### Step 3: Prepare Python Environment

Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

### Step 4: Generate Synthetic Security Events

Create the data directory:

```powershell
New-Item -ItemType Directory -Force data
```

Generate 20,000 synthetic security events:

```powershell
python scripts/generate_events.py --output data/sample_events.jsonl --count 20000
```

Ingest the generated events:

```powershell
python scripts/ingest_events.py --input data/sample_events.jsonl
```

The ingestion process stores events in SQLite and evaluates the configured detection rules.

### Step 5: Configure Analyst Credentials

Generate application credentials:

```powershell
python scripts/generate_cehpoint_credentials.py
```

Create a `.env` file in the project root and configure the generated values:

- `SOC_USERNAME`
- `SOC_PASSWORD_SALT`
- `SOC_PASSWORD_HASH`
- `SOC_SESSION_SECRET`

Never commit `.env` or expose its contents publicly.

### Step 6: Build and Start CEHpoint

Make sure Docker Desktop is running.

Build and start the application:

```powershell
docker compose up -d --build
```

Check container status:

```powershell
docker compose ps
```

The expected container status is:

```text
Up (healthy)
```

### Step 7: Access CEHpoint

Open your browser:

http://localhost:8000

Sign in using the analyst credentials configured during setup.

### Useful Docker Commands

View application logs:

```powershell
docker compose logs -f
```

Stop the application:

```powershell
docker compose down
```

Restart the application:

```powershell
docker compose up -d
```

The SQLite database is stored in the mounted data directory and persists when the container is stopped using `docker compose down`.

---

## 7. AI Investigation Workflow

When an alert is available, the investigation agent gathers relevant evidence through predefined tools.

The investigation workflow includes:

1. Retrieve alert evidence.
2. Search related security events.
3. Check source IP information against local demonstration intelligence.
4. Inspect process-tree information when applicable.
5. Search historical cases.
6. Submit collected evidence to the local LLM.
7. Generate an investigation result.
8. Store the investigation trace.

### Investigation Tools

| Tool | Purpose |
|---|---|
| `get_alert_evidence` | Retrieve evidence associated with an alert |
| `search_logs` | Search security event records |
| `check_ip_reputation` | Check local IP intelligence |
| `lookup_process_tree` | Retrieve available process-tree information |
| `search_past_cases` | Search previous cases |

These tools are designed for read-only investigation.

---

## 8. Security Detection

The initial Linux SSH detection rule identifies suspicious authentication activity.

### Rule: LINUX-SSH-001

**Detection:** SSH brute force followed by successful login.

The rule identifies:

- At least five failed SSH authentication attempts.
- The same source IP address.
- The same username.
- A successful SSH login following the failures.
- Activity within the configured detection window.

The system creates an alert and associates it with an initial case.

The project also includes synthetic Windows scenarios, although the initial detection rule does not cover every generated scenario.

---

## 9. Case Management

CEHpoint provides an analyst workflow for managing detected security incidents.

Available operations include:

- Assigning cases.
- Updating case status.
- Adding investigation comments.
- Reviewing audit history.
- Closing cases with a mandatory closure reason.
- Reopening cases.

The analyst remains responsible for reviewing the AI investigation and making the final decision.

---

## 10. Authentication and Security Controls

CEHpoint includes several application-level security controls.

| Security Control | Implementation |
|---|---|
| Password storage | PBKDF2-HMAC-SHA256 |
| Session management | HMAC-signed cookies |
| Cookie protection | HttpOnly and SameSite |
| CSRF protection | Origin and Fetch Metadata validation |
| Login rate limiting | Five failed attempts within the configured window |
| API protection | Authentication middleware |
| Investigation database access | Read-only SQLite connections |
| Container execution | Non-root application user |
| Network exposure | Localhost-bound Docker port |

The login rate limiter currently uses in-memory storage. Its counters reset when the application restarts.

---

## 11. API Endpoints

The application exposes FastAPI endpoints for application health, alert management and case workflows.

| Endpoint | Purpose |
|---|---|
| `GET /` | Main SOC dashboard |
| `GET /health` | Application and database health |
| `GET /login` | Analyst login page |
| `POST /login` | Analyst authentication |
| `POST /logout` | End analyst session |
| `GET /api/alerts` | Retrieve alert data |
| `GET /api/alerts/{alert_id}` | Retrieve alert information and evidence |
| `GET /reports/daily` | Generate daily report |

Additional case-management and investigation routes are implemented in the application.

---

## 12. Testing and Validation

The project has undergone focused functional and security testing.

Verified areas include:

- Synthetic event generation and ingestion.
- Alert creation.
- AI investigation using Ollama.
- Read-only investigation tools.
- Investigation trace persistence.
- Docker deployment.
- Database persistence.
- Analyst authentication.
- Invalid-session rejection.
- CSRF request rejection.
- Login rate limiting.
- Unauthenticated API access rejection.
- Case assignment and comments.
- Case closure validation.
- Daily PDF report generation.

These checks represent prototype-level validation, not a comprehensive penetration test.

---

## 13. Known Limitations

CEHpoint is a prototype, not a production SIEM or enterprise SOC platform.

Current limitations include:

- Synthetic security telemetry is used for demonstration.
- IP reputation relies on local demonstration intelligence, not a live threat-intelligence service.
- The local LLM has limited capabilities compared with larger models.
- Login rate limiting is stored in memory.
- The investigation timeout is enforced between tool calls rather than through guaranteed interruption of an active operation.
- HTTPS is not configured in the local deployment.
- The application does not perform automated incident response.
- Windows and Linux detection coverage is limited.
- The application is designed for a small local deployment rather than a distributed SOC.

Do not use this prototype to process sensitive production security logs without additional security, privacy, access-control and operational review.

---

## 14. Future Improvements

Potential future development includes:

- Additional Sigma-compatible detection rules.
- More comprehensive Windows event analysis.
- External threat-intelligence integration.
- Improved investigation confidence scoring.
- Multi-user role-based access control.
- Persistent login throttling.
- Improved agent evaluation and hallucination testing.
- Centralized audit logging.
- Enhanced reporting and visual analytics.
- Production-grade deployment security.

---

## 15. Project Philosophy

CEHpoint follows three core principles:

**Local-first:** Keep the investigation workflow and LLM inference within the local environment.

**Evidence-driven:** AI conclusions should be supported by retrieved security evidence.

**Human-in-the-loop:** Analysts retain control over investigation decisions and case closure.

---

## License


Copyright © 2026 Faizur Rahman. All Rights Reserved.

This repository is publicly available for viewing and portfolio evaluation.

No permission is granted to copy, modify, redistribute, sublicense, or use this software commercially without prior written permission from the copyright holder.