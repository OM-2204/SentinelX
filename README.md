# SentinelX — Agentic Drone Security Intelligence

**SentinelX** is a drone-security monitoring prototype built for the FlytBase Agentic AI Engineer assignment. It turns simulated drone frame descriptions and telemetry into structured observations, policy-based alerts, incident groups, searchable evidence, and analyst-facing summaries.

**Live application:** https://sentinelx-afppkbrmcpfjttzv6hj2cs.streamlit.app/

> **Prototype scope:** The current application uses text-described simulated frames and simulated telemetry, as permitted by the assignment. It does not currently perform live video ingestion, image-based object detection, face recognition, or visual multi-object tracking.

---

## Contents

- [What SentinelX does](#what-sentinelx-does)
- [Key capabilities](#key-capabilities)
- [Application workflow](#application-workflow)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Run locally](#run-locally)
- [Configure the optional OpenAI integration](#configure-the-optional-openai-integration)
- [Load or upload observations](#load-or-upload-observations)
- [Alert rules](#alert-rules)
- [Testing](#testing)
- [Design decisions and limitations](#design-decisions-and-limitations)
- [Possible production extensions](#possible-production-extensions)

## What SentinelX does

SentinelX is designed as a security analyst for a property monitored by a drone. It processes each simulated frame together with its timestamp and telemetry, extracts a structured observation, evaluates configured security rules, and stores the result for later investigation.

The goal is to help an operator answer questions such as:

- What objects and activities were observed?
- Which events occurred in a restricted zone?
- Were people or vehicles observed during night hours?
- Did the drone exceed its configured altitude limit?
- Which frames support a particular alert?
- What other observations occurred around the time and place of an incident?

The application distinguishes recorded observations from inferred risk. An alert is a prompt for human review, not proof of malicious intent.

## Key capabilities

### 1. Property overview

The Overview page presents operational KPIs, a short activity briefing, a schematic location view based on telemetry coordinates, an incident queue, an activity timeline, and vehicle activity summaries.

### 2. Frame-by-frame live replay

The Live monitor replays the indexed observations in timestamp order. Operators can play, pause, step through, or restart the replay. Alerts are evaluated against the frames received up to the current replay position, so the interface demonstrates how alerts emerge during a monitoring session.

### 3. Searchable frame index

The Frame search page filters stored observations by:

- Object type
- Zone
- Text in the description or extracted object attributes
- Time of day, including overnight time ranges

Matching records can be exported as CSV.

### 4. Incident grouping and investigation

Related alerts in the same zone that occur within a 15-minute interval are grouped into an incident. The Incidents page provides:

- Incident severity, zone, time range, and evidence frame IDs
- New, Acknowledged, and Resolved status controls for the current browser session
- A standard response playbook
- A view explaining which rules fired
- Supporting evidence frames
- A downloadable Markdown incident report

When an OpenAI API key is configured, an optional AI investigator can use tools to search the frame index and inspect zone alerts before producing an assessment. The investigator's cited frame IDs are checked against the indexed observations.

### 5. Ask the analyst

The analyst answers questions using stored observations and alert records. With an OpenAI API key, it uses an LLM with the database records as its evidence context. Without a key, the application uses a local keyword-based retrieval fallback.

The assistant is instructed to distinguish observed facts from inferences, avoid claims unsupported by the records, and cite frame IDs and timestamps where available.

### 6. Data ingestion and setup

The Data & setup page supports:

- Loading or refreshing the built-in synthetic scenario
- Uploading simulated observations in CSV or JSON format
- Previewing uploaded records before processing
- Clearing stored observations and alerts after confirmation

### 7. System and methodology

The final page documents the processing flow, alert policy, and prototype limitations.

## Application workflow

```text
Simulated frame descriptions + drone telemetry
                    |
                    v
          Input validation and parsing
                    |
                    v
        Structured observation extraction
                    |
                    v
             SQLite frame index
                    |
                    v
          Deterministic alert rules
                    |
                    v
       Evidence-linked alerts and incidents
                    |
          +---------+----------+
          |         |          |
          v         v          v
       Overview  Replay     Frame search
                    |
                    v
       Incident investigation / Analyst Q&A
```

## Technology stack

| Component | Technology | Role |
|---|---|---|
| Application UI | Streamlit | Multi-page interactive dashboard |
| Core processing | Python | Parsing, rule evaluation, incident logic |
| Data handling | Pandas | CSV/JSON ingestion and tabular filtering |
| Persistence | SQLite | Store observations and alerts |
| Charts | Plotly | Activity timeline and visual summaries |
| Optional AI integration | OpenAI Python SDK | Grounded Q&A and tool-using incident review |

## Project structure

```text
sentinelx/
├── app.py                  # Streamlit application and dashboard pages
├── agent.py                # Tool-using AI incident investigator
├── ai_assistant.py         # Grounded analyst Q&A and local fallback
├── database.py             # SQLite schema and persistence functions
├── demo_data.py            # Built-in synthetic drone scenario
├── engine.py               # Frame parsing, object extraction and alert rules
├── incidents.py            # Groups related alerts into incidents
├── requirements.txt        # Runtime dependencies
├── README.md
└── tests/
    ├── test_behaviour.py   # Behaviour-oriented tests
    └── test_engine.py      # Unit tests for the analysis engine
```

The SQLite database file (`sentinelx.db`) is created or initialized by the application. Keep generated database files out of source control if you do not intend to publish demo records.

## Run locally

### Prerequisites

- Python 3.10 or newer recommended
- Git (optional, for cloning the repository)

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd sentinelx
```

If you downloaded the source ZIP instead, extract it and open the `sentinelx` project folder in your terminal.

### 2. Create and activate a virtual environment

**Windows PowerShell / Command Prompt**

```bash
python -m venv .venv
.venv\Scripts\activate
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Start the application

```bash
streamlit run app.py
```

Open the local address printed in the terminal (usually `http://localhost:8501`).

### 5. Load the demo data

1. Open **Data & setup** in the sidebar.
2. Click **Load / refresh demo scenario**.
3. Open **Overview** to see the indexed frames and incident queue.
4. Explore **Live monitor**, **Frame search**, **Incidents**, and **Ask the analyst**.

All records in the built-in scenario are synthetic.

## Configure the optional OpenAI integration

The application can run without an API key. Without one, analyst questions use local retrieval, and incident rule alerts and the standard playbook remain available.

To enable the LLM-based analyst and incident investigator, configure an OpenAI API key and, optionally, a model name.

### Environment variables

**Windows PowerShell**

```powershell
$env:OPENAI_API_KEY="your_api_key"
$env:OPENAI_MODEL="your_supported_model"
streamlit run app.py
```

**macOS / Linux**

```bash
export OPENAI_API_KEY="your_api_key"
export OPENAI_MODEL="your_supported_model"
streamlit run app.py
```

### Streamlit secrets

Create `.streamlit/secrets.toml` locally:

```toml
OPENAI_API_KEY = "your_api_key"
OPENAI_MODEL = "your_supported_model"
```

Use a model supported by the OpenAI Responses API and available to your account. Do not commit API keys, `.env` files, or populated secrets files to GitHub. For Streamlit Community Cloud, add the values through the app's Secrets settings.

## Load or upload observations

The application accepts CSV and JSON files.

### Required fields

| Field | Description |
|---|---|
| `frame_id` | Unique identifier for the frame |
| `timestamp` | ISO 8601 timestamp |
| `description` | Text description of what is visible in the frame |

### Optional fields

| Field | Description |
|---|---|
| `zone` | Named area where the observation was recorded |
| `latitude` | Drone latitude |
| `longitude` | Drone longitude |
| `altitude_m` | Drone altitude in metres |
| `drone_status` | Drone status label |

### CSV example

```csv
frame_id,timestamp,description,zone,latitude,longitude,altitude_m,drone_status
F101,2026-12-10T00:03:00,A person standing near the main gate,Main gate,20.2961,85.8245,38,PATROL
F102,2026-12-10T00:08:00,A person still waiting near the main gate,Main gate,20.2961,85.8245,38,PATROL
F103,2026-12-10T09:15:00,A blue delivery truck entering the property,Main gate,20.2962,85.8246,42,PATROL
```

### JSON example

```json
[
  {
    "frame_id": "F101",
    "timestamp": "2026-12-10T00:03:00",
    "description": "A person standing near the main gate",
    "zone": "Main gate",
    "latitude": 20.2961,
    "longitude": 85.8245,
    "altitude_m": 38,
    "drone_status": "PATROL"
  }
]
```

For JSON uploads, the application also accepts an object containing a `frames` array.

## Alert rules

The current prototype applies deterministic rules to structured observations.

| Rule ID | Severity | Trigger condition |
|---|---|---|
| `RESTRICTED_ZONE_PERSON` | HIGH | A person is described in `restricted yard` or `fuel storage` |
| `NIGHT_ACTIVITY` | HIGH | A person is described as standing, waiting, or loitering during 22:00–05:00 |
| `ZONE_DWELL_TIME` | HIGH | Person observations in the same zone span at least 5 minutes, with no gap greater than 10 minutes |
| `NIGHT_VEHICLE` | MEDIUM | A vehicle is described approaching or entering during 22:00–05:00 |
| `ALTITUDE_LIMIT` | HIGH | Reported drone altitude is above 120 metres |
| `URGENT_ACTIVITY_CUE` | MEDIUM | The frame description contains a configured urgent-activity cue, such as running, fighting, falling, or climbing |

Alert records include a rule ID, explanation, timestamp, zone, severity, and supporting frame IDs. Related alerts are grouped into incidents by zone and time proximity.

These thresholds and zone names are prototype policies. They should be configured to match a real site's operating procedures before operational use.

## Testing

Install the test dependency:

```bash
pip install pytest
```

Run the behaviour and engine tests:

```bash
python -m pytest -q
```

The repository also includes `unittest`-based engine tests, which can be run with:

```bash
python -m unittest discover -s tests -v
```

Tests cover examples such as vehicle extraction, night activity, restricted-zone alerts, dwell-time correlation, altitude limits, repeated vehicle entries, and invalid timestamps.

## Design decisions and limitations

- **Simulation rather than live video:** Frames are represented by text descriptions. The prototype does not decode video or run a computer-vision detector.
- **Heuristic extraction:** Object type, label, colour, and activity are extracted from description text using conservative keyword and pattern matching.
- **No verified physical identity:** The entity key is derived from observable attributes and zone. Similar descriptions do not prove that two sightings are the same person or vehicle.
- **Dwell-time is zone/time correlation:** Repeated person observations in a zone can trigger a dwell alert, but cannot prove continuous presence or physical identity.
- **Alerting is rule-based:** The policy engine produces explainable alerts. AI investigation is an optional review layer and does not replace the deterministic rules.
- **AI availability is optional:** If no API key is configured, the local retrieval assistant remains available. The LLM features depend on valid credentials, network access, and model availability.
- **SQLite is suitable for this prototype:** A production multi-drone deployment would need a server database and a more robust event-ingestion architecture.
- **Incident status is session-scoped:** New, Acknowledged, and Resolved status selections are held in the current browser session and are not persisted as durable incident workflow state.

All alerts should be verified by an authorised human operator before action.

## Possible production extensions

A production-ready system could extend this prototype with:

1. Video ingestion and frame extraction from supported drone streams.
2. A vision model and multi-object tracker for image-grounded detections and identity continuity.
3. Time-synchronized telemetry ingestion and geofence validation.
4. A server database, message queue, and scalable event-processing workers.
5. Persistent incident acknowledgement, assignment, and resolution workflows.
6. Authentication, role-based access, audit logs, and data-retention controls.
7. Alert delivery integrations and human escalation procedures.
8. Evaluation using labelled video, precision/recall metrics, false-alarm analysis, and latency measurements.

---

## Project

**SentinelX — Agentic Drone Security Intelligence**  
Live demo: https://sentinelx-afppkbrmcpfjttzv6hj2cs.streamlit.app/

Built as a demonstration prototype using synthetic observations and simulated telemetry.
