# SentinelX — Agentic Drone Security Intelligence

SentinelX is a prototype for the FlytBase Agentic AI Engineer assignment. It demonstrates a drone security analyst using **simulated video-frame descriptions and simulated telemetry**, which the assignment explicitly permits.

## Differentiators

- Evidence-first alerts: every alert includes a rule ID, explanation and supporting frame IDs.
- Cross-frame context: repeated observations are retained in a persistent SQLite index.
- Dwell-time reasoning: observations in the same zone are correlated over time, with an explicit caveat that text-only simulation cannot prove physical identity.
- Incident reconstruction: inspect observations around an alert in chronological order.
- Grounded Q&A: optional LLM responses receive only database observations and alerts; local retrieval works without an API key.
- Transparent limitations: no claim of live video inference, face recognition or true multi-object tracking.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit. Go to **Data Ingestion → Load / refresh demo scenario**.

## Optional LLM assistant

Set `OPENAI_API_KEY` in your environment, or configure it as a Streamlit secret. The app remains usable without a key; it falls back to transparent local retrieval.

Example `.streamlit/secrets.toml`:

```toml
OPENAI_API_KEY = "your-key"
OPENAI_MODEL = "gpt-4o-mini"
```

Do not commit secrets to GitHub.

## Upload schema

CSV or JSON. Required fields: `frame_id`, `timestamp` (ISO 8601), `description`. Optional: `zone`, `latitude`, `longitude`, `altitude_m`, `drone_status`.

Example:

```csv
frame_id,timestamp,description,zone,latitude,longitude,altitude_m
F101,2026-12-10T00:03:00,"A person standing near the main gate",Main gate,20.2961,85.8245,38
```

## Alert policy in this prototype

- Person in `Restricted yard` or `Fuel storage` → high-priority review alert.
- Person described as standing, waiting or loitering during 22:00–05:00 → high-priority review alert.
- Person observations spanning at least five minutes in the same zone → possible dwell alert.
- Altitude above 120 m → high-priority telemetry alert.
- Urgent activity cue in a description → medium-priority review alert.

These are configurable demonstration policies, not universal security rules. Human verification is required before action.

## Architecture

`Frame descriptions + telemetry → structured extraction → SQLite index → deterministic policy engine → evidence-linked alerts → dashboard / investigation / grounded Q&A`

## Limitations and production roadmap

The current prototype does not ingest live drone streams or perform computer vision. Frame descriptions are supplied by the simulator or uploaded CSV/JSON. Entity matching is a heuristic over object attributes and zone, not visual re-identification. Dwell-time inference is based on repeated observations in a zone and cannot establish that the same person remained there.

A production version would add video ingestion, a vision model and multi-object tracker, synchronized telemetry ingestion, geofencing, event streaming, access control, audit logging, retention policies, alert acknowledgement and human escalation.

## Tests

Run:

```bash
python -m unittest discover -s tests -v
```

All data in the built-in demo scenario is synthetic.
