from __future__ import annotations

import html
import json
from datetime import time

import altair as alt
import pandas as pd
import streamlit as st

from agent import investigate, load_settings
from ai_assistant import answer_question
from database import clear_all, init_db, load_alerts, load_observations, replace_alerts, save_observations
from demo_data import DEMO_FRAMES
from engine import Alert, Observation, evaluate_alerts, parse_frame_dict, parse_observation
from incidents import group_incidents

st.set_page_config(page_title="SentinelX | Drone Security", page_icon="🛰️", layout="wide")
init_db()

st.markdown("""
<style>
.block-container{padding-top:2.4rem;max-width:1450px}
h1{font-size:1.9rem!important;padding-bottom:.2rem!important}
h3{font-size:1.05rem!important}
section[data-testid="stSidebar"]{border-right:1px solid #1e2b40}
section[data-testid="stSidebar"] button{justify-content:flex-start;border:0;border-radius:8px}
section[data-testid="stSidebar"] button>div{justify-content:flex-start}
section[data-testid="stSidebar"] button[kind="secondary"]{background:transparent;color:#a9b8cc}
.sx-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:6px 0 14px}
.sx-kpi{background:linear-gradient(160deg,#142136,#0f1a2b);border:1px solid #24344c;border-radius:12px;padding:14px 16px}
.sx-kpi b{display:block;font-size:30px;line-height:1.25}
.sx-kpi span{color:#9eafc4;font-size:12.5px}
.sx-brief{border:1px solid #24344c;border-radius:12px;padding:13px 16px;background:#0f1a2b;margin:6px 0}
.sx-card{background:#111c2d;border:1px solid #26364b;border-left:4px solid #64748b;border-radius:10px;padding:12px 15px;margin-bottom:9px}
.sx-HIGH{border-left-color:#ef4444}.sx-MEDIUM{border-left-color:#f59e0b}.sx-LOW{border-left-color:#eab308}.sx-OK{border-left-color:#22c55e}
.sx-badge{float:right;font-size:10.5px;font-weight:700;padding:2px 8px;border-radius:20px;border:1px solid currentColor}
.sx-b-HIGH{color:#f87171}.sx-b-MEDIUM{color:#fbbf24}.sx-b-LOW{color:#fde047}
.sx-muted{color:#9eafc4;font-size:13px}
.sx-log{font-family:ui-monospace,Menlo,monospace;font-size:13px;padding:6px 0;border-bottom:1px solid #1e2b40}
.sx-map{background:#0c1626;border:1px solid #24344c;border-radius:12px;width:100%}
</style>
""", unsafe_allow_html=True)

SEVERITY_ICON = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}
SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
RECOMMENDATIONS = {
    "RESTRICTED_ZONE_PERSON": ["Check whether anyone is authorised to be in this zone now.", "Send a guard and keep the drone on the area."],
    "NIGHT_ACTIVITY": ["Turn on perimeter lighting and review the evidence frames.", "Challenge by speaker or send a guard if the person is not expected."],
    "ZONE_DWELL_TIME": ["Reposition the drone for a closer view to confirm it is the same person.", "Escalate to the on-duty supervisor if the presence continues."],
    "NIGHT_VEHICLE": ["Check the delivery or visitor schedule for this time.", "Confirm the driver and vehicle before allowing further access."],
    "ALTITUDE_LIMIT": ["Command the drone below the altitude limit or return it to dock.", "Check flight plan and altimeter health before the next sortie."],
    "URGENT_ACTIVITY_CUE": ["Review the frame immediately and verify what is happening.", "Call emergency services if a threat to people is confirmed."],
}
VISIT_GAP_MINUTES = 10


def esc(value) -> str:
    """Escape data before it goes into HTML: uploaded text is untrusted."""
    return html.escape(str(value if value is not None else ""))


def clock(ts, with_date=False) -> str:
    return pd.to_datetime(ts).strftime("%d %b, %H:%M" if with_date else "%H:%M")


def subject(o) -> str:
    label = str(o.get("object_label") or o.get("object_type") or "object")
    color = str(o.get("color") or "")
    if color and color.lower() not in ("unknown", "none") and color.lower() not in label.lower():
        label = f"{color} {label}"
    return label[:1].upper() + label[1:]


def log_line(o) -> str:
    return f"{subject(o)} spotted at {o.get('zone') or 'unknown zone'}, {clock(o['timestamp'])}."


def to_typed(rows):
    return [Observation(**{k: r.get(k) for k in Observation.__dataclass_fields__}) for r in rows]


def as_dict(alert):
    return {k: getattr(alert, k) for k in Alert.__dataclass_fields__}


def sort_alerts(items):
    return sorted(items, key=lambda a: (SEVERITY_RANK.get(a["severity"], 0), str(a["timestamp"])), reverse=True)


def ingest(frames):
    parsed = [parse_observation(parse_frame_dict(f)) for f in frames]
    save_observations(parsed)
    generated = evaluate_alerts(to_typed(load_observations()))
    replace_alerts(generated)
    return len(parsed), len(generated)


def alert_card(a):
    st.markdown(
        f"<div class='sx-card sx-{esc(a['severity'])}'><b>{SEVERITY_ICON.get(a['severity'], '🔵')} {esc(a['title'])}</b>"
        f"<div class='sx-muted'>{esc(clock(a['timestamp'], True))} · {esc(a['zone'])}</div>"
        f"<div style='margin-top:6px'>{esc(a['explanation'])}</div>"
        f"<div class='sx-muted' style='margin-top:6px'>Evidence: {esc(', '.join(map(str, a['evidence_frames'])))}</div></div>",
        unsafe_allow_html=True,
    )


def vehicle_log(rows):
    """Count entries and exits per vehicle description. Repeats within VISIT_GAP_MINUTES are one event."""
    seen = {}
    for o in sorted(rows, key=lambda r: pd.to_datetime(r["timestamp"])):
        if o.get("object_type") != "vehicle":
            continue
        ts = pd.to_datetime(o["timestamp"])
        v = seen.setdefault(subject(o), {"entry": 0, "exit": 0, "sightings": 0, "last": {}, "zones": set()})
        action = o.get("activity")
        if action in ("entry", "exit"):
            previous = v["last"].get(action)
            if previous is None or (ts - previous).total_seconds() > VISIT_GAP_MINUTES * 60:
                v[action] += 1
            v["last"][action] = ts
        v["sightings"] += 1
        v["seen_at"] = ts
        v["zones"].add(str(o.get("zone")))
    return [{"Vehicle": name, "Entries": v["entry"], "Exits": v["exit"], "Sightings": v["sightings"],
             "Last seen": clock(v["seen_at"], True), "Zones": ", ".join(sorted(v["zones"]))} for name, v in seen.items()]


def summary_sentence(rows, found):
    people = sum(o.get("object_type") == "person" for o in rows)
    vehicles = sum(o.get("object_type") == "vehicle" for o in rows)
    text = f"{vehicles} vehicle and {people} person observations across {len({o.get('zone') for o in rows})} zones"
    if not found:
        return text + ", with no incidents."
    top = found[0]
    return (text + f"; {len(found)} incident(s) need review, the most urgent being “{top['title']}” "
            f"at {top['zone']}, {clock(top['start'])}.")


def incident_card(i):
    when = clock(i["start"], True) + (f" to {clock(i['end'])}" if i["end"] != i["start"] else "")
    st.markdown(
        f"<div class='sx-card sx-{esc(i['severity'])}'><span class='sx-badge sx-b-{esc(i['severity'])}'>{esc(i['severity'])}</span>"
        f"<b>{esc(i['title'])}</b><div class='sx-muted'>{esc(i['zone'])} · {esc(when)}</div>"
        f"<div class='sx-muted'>{len(i['alerts'])} alert(s) · {len(i['frames'])} evidence frame(s)</div></div>",
        unsafe_allow_html=True,
    )


def site_map(rows, found, current=None):
    """Schematic map from telemetry coordinates; marker colour shows each zone's worst incident."""
    df = pd.DataFrame(rows).dropna(subset=["latitude", "longitude"])
    if df.empty:
        st.caption("No position telemetry to draw.")
        return
    points = df.groupby("zone")[["latitude", "longitude"]].mean()
    colors = {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#eab308"}
    worst = {}
    for i in found:
        worst.setdefault(i["zone"], i["severity"])

    def scale(value, series, low, high):
        span = series.max() - series.min()
        return (low + high) / 2 if span == 0 else low + (value - series.min()) / span * (high - low)

    parts = ["<svg class='sx-map' viewBox='0 0 640 360' role='img' aria-label='Property map'>"]
    parts += [f"<line x1='{x}' y1='0' x2='{x}' y2='360' stroke='#16243a'/>" for x in range(80, 640, 80)]
    parts += [f"<line x1='0' y1='{y}' x2='640' y2='{y}' stroke='#16243a'/>" for y in range(60, 360, 60)]
    for zone, row in points.iterrows():
        x = scale(row.longitude, points.longitude, 80, 500)
        y = scale(row.latitude, points.latitude, 315, 45)
        level = worst.get(zone)
        color = colors.get(level, "#22c55e")
        if zone == current:
            parts.append(f"<circle cx='{x}' cy='{y}' r='24' fill='none' stroke='#60a5fa' stroke-width='3'/>")
        parts.append(f"<circle cx='{x}' cy='{y}' r='15' fill='{color}' opacity='.22'/><circle cx='{x}' cy='{y}' r='7' fill='{color}'/>")
        parts.append(f"<text x='{x + 22}' y='{y}' fill='#e8eef7' font-size='14' font-weight='600'>{esc(zone)}</text>")
        parts.append(f"<text x='{x + 22}' y='{y + 15}' fill='#8ea1bb' font-size='11'>{esc(level or 'clear')}</text>")
    st.markdown("".join(parts) + "</svg>", unsafe_allow_html=True)


def timeline_chart(rows):
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df.timestamp)
    kinds = ["person", "vehicle", "unknown"]
    chart = alt.Chart(df).mark_circle(size=170, opacity=0.9).encode(
        x=alt.X("time:T", title=None, axis=alt.Axis(format="%d %b %H:%M", labelAngle=0, tickCount=6)),
        y=alt.Y("zone:N", title=None),
        color=alt.Color("object_type:N", title=None, scale=alt.Scale(domain=kinds, range=["#3987e5", "#199e70", "#8b95a5"]),
                        legend=alt.Legend(orient="top")),
        tooltip=["frame_id", alt.Tooltip("time:T", format="%d %b %H:%M"), "zone", "description"],
    ).properties(height=250)
    st.altair_chart(chart)


# First visit to an empty deployment: load the demo so reviewers never see a blank screen.
if "seeded" not in st.session_state:
    st.session_state.seeded = True
    if not load_observations():
        try:
            ingest(DEMO_FRAMES)
        except Exception as e:
            st.error(f"Demo loading failed: {e}")

obs = load_observations()
alerts = sort_alerts(load_alerts())

found = group_incidents(alerts)
statuses = st.session_state.setdefault("statuses", {})
open_found = [i for i in found if statuses.get(i["id"]) != "Resolved"]

PAGES = {"Overview": "dashboard", "Live monitor": "play_circle", "Frame search": "search", "Incidents": "warning",
         "Ask the analyst": "forum", "Data & setup": "upload_file", "How it works": "info"}
st.session_state.setdefault("page", "Overview")


def go(name):
    st.session_state.page = name


with st.sidebar:
    st.markdown("## 🛰️ SentinelX")
    st.caption("Drone security analyst")
    for name, icon in PAGES.items():
        st.button(name, key=f"nav_{name}", icon=f":material/{icon}:", width="stretch",
                  type="primary" if st.session_state.page == name else "secondary", on_click=go, args=(name,))
    st.divider()
    urgent = sum(i["severity"] == "HIGH" for i in open_found)
    if urgent:
        st.error(f"{urgent} high-priority incident(s) open")
    else:
        st.success("No high-priority incidents open")
    st.caption("Simulation mode: video is text-described frames; telemetry is simulated.")
page = st.session_state.page

if flash := st.session_state.pop("flash", None):
    st.success(flash)

if page == "Overview":
    st.title("Property overview")
    if not obs:
        st.info("No data yet. Open **Data & setup** to load the demo or upload frames.")
    else:
        latest = max(obs, key=lambda o: o["timestamp"])
        st.caption(f"Last frame received {clock(latest['timestamp'], True)} · {latest.get('zone')}")
        kpis = [(len(open_found), "Open incidents"), (sum(i["severity"] == "HIGH" for i in open_found), "High priority"),
                (len(obs), "Frames indexed"), (sum(o.get("object_type") == "vehicle" for o in obs), "Vehicle observations"),
                (sum(o.get("object_type") == "person" for o in obs), "People observations")]
        st.markdown("<div class='sx-kpis'>" + "".join(f"<div class='sx-kpi'><b>{v}</b><span>{label}</span></div>" for v, label in kpis)
                    + "</div>", unsafe_allow_html=True)
        st.markdown(f"<div class='sx-brief'><b>Briefing</b> · {esc(summary_sentence(obs, open_found))}</div>", unsafe_allow_html=True)

        if load_settings()[0]:
            if st.button("Write AI one-sentence summary"):
                answer, mode = answer_question("Summarise all the activity in exactly one sentence.", obs, alerts)
                st.session_state.ai_summary = (answer, mode)
            if "ai_summary" in st.session_state:
                st.info(st.session_state.ai_summary[0])
                st.caption(f"Answer mode: {st.session_state.ai_summary[1]}")

        left, right = st.columns([1.5, 1])
        with left:
            st.subheader("Property map")
            site_map(obs, open_found)
            st.caption("Schematic from telemetry coordinates, not to scale.")
        with right:
            st.subheader("Incident queue")
            for i in open_found[:4]:
                incident_card(i)
            if not open_found:
                st.success("Nothing to action.")
            else:
                st.button("Investigate incidents", on_click=go, args=("Incidents",), type="primary")

        st.subheader("Activity timeline")
        timeline_chart(obs)
        st.subheader("Vehicle activity")
        visits = vehicle_log(obs)
        if visits:
            st.dataframe(pd.DataFrame(visits), hide_index=True)
            st.caption("All indexed days. Vehicles are matched on description, not licence plate.")
        else:
            st.caption("No vehicles observed.")

elif page == "Live monitor":
    st.title("Live monitor")
    st.caption("Replays indexed frames one at a time. Rules see only the frames received so far, so alerts appear when they would in real operation.")
    if not obs:
        st.info("Load data first in **Data & setup**.")
    else:
        stream = sorted(obs, key=lambda o: pd.to_datetime(o["timestamp"]))
        state = st.session_state
        state.setdefault("pos", 1)
        state.setdefault("playing", False)
        state.pos = min(state.pos, len(stream))
        b1, b2, b3, _ = st.columns([1, 1, 1, 4])
        if b1.button("⏸ Pause" if state.playing else "▶ Play", type="primary"):
            state.playing = not state.playing
            if state.playing and state.pos >= len(stream):
                state.pos = 1
            st.rerun()
        if b2.button("Step ›"):
            state.playing = False
            state.pos = min(state.pos + 1, len(stream))
        if b3.button("↺ Restart"):
            state.playing = False
            state.pos = 1

        @st.fragment(run_every=1.5 if state.playing else None)
        def replay():
            now = stream[state.pos - 1]
            seen = stream[:state.pos]
            live = [as_dict(a) for a in evaluate_alerts(to_typed(seen))]
            fresh = [a for a in live if str(now["frame_id"]) in map(str, a["evidence_frames"])]
            st.progress(state.pos / len(stream), text=f"Frame {state.pos} of {len(stream)}")
            c1, c2, c3 = st.columns(3)
            c1.metric("Drone time", clock(now["timestamp"]))
            c2.metric("Zone", str(now.get("zone")))
            altitude = now.get("altitude_m")
            c3.metric("Altitude", f"{altitude} m" if altitude is not None else "n/a")
            st.markdown(f"<div class='sx-card'><div class='sx-muted'>{esc(now['frame_id'])}</div>"
                        f"<b>{esc(now.get('description'))}</b></div>", unsafe_allow_html=True)
            site_map(obs, group_incidents(live), current=now.get("zone"))
            left, right = st.columns(2)
            with left:
                st.subheader("Event log")
                for o in reversed(seen[-8:]):
                    st.markdown(f"<div class='sx-log'>{esc(log_line(o))}</div>", unsafe_allow_html=True)
            with right:
                st.subheader("Alerts triggered by this frame")
                for a in sort_alerts(fresh):
                    alert_card(a)
                if not fresh:
                    st.markdown("<div class='sx-card sx-OK'>No alert from this frame.</div>", unsafe_allow_html=True)
                st.caption(f"{len(live)} alert(s) active so far.")
            if state.playing:
                if state.pos < len(stream):
                    state.pos += 1
                else:
                    state.playing = False
                    st.rerun()

        replay()

elif page == "Frame search":
    st.title("Frame search")
    st.caption("Query the frame index by object, zone, time of day or text.")
    if not obs:
        st.info("No indexed frames yet.")
    else:
        df = pd.DataFrame(obs)
        c1, c2, c3 = st.columns(3)
        kind = c1.selectbox("Object type", ["All"] + sorted(df.object_type.dropna().unique()))
        zone = c2.selectbox("Zone", ["All"] + sorted(df.zone.dropna().unique()))
        term = c3.text_input("Text search", placeholder="e.g. truck").strip().lower()
        c4, c5, _ = st.columns(3)
        start = c4.time_input("From time", time(0, 0))
        end = c5.time_input("To time", time(23, 59))
        st.caption("Set From later than To to search overnight, for example 22:00 to 05:00.")

        result = df.copy()
        if kind != "All":
            result = result[result.object_type == kind]
        if zone != "All":
            result = result[result.zone == zone]
        if term:
            text = result[["description", "object_label", "color"]].fillna("").astype(str).agg(" ".join, axis=1)
            result = result[text.str.lower().str.contains(term, regex=False)]
        minutes = pd.to_datetime(result.timestamp).map(lambda t: t.hour * 60 + t.minute)
        low, high = start.hour * 60 + start.minute, end.hour * 60 + end.minute
        result = result[((minutes >= low) & (minutes <= high)) if low <= high else ((minutes >= low) | (minutes <= high))]
        result = result.sort_values("timestamp")

        st.markdown(f"**{len(result)} matching frame(s)**")
        if len(result):
            columns = ["timestamp", "frame_id", "description", "object_type", "object_label", "zone", "altitude_m", "confidence"]
            st.dataframe(result.reindex(columns=columns), hide_index=True)
            with st.expander("As log lines"):
                st.text("\n".join(log_line(o) for o in result.to_dict(orient="records")))
            st.download_button("Export CSV", result.to_csv(index=False), "sentinelx_events.csv", "text/csv")

elif page == "Incidents":
    st.title("Incidents")
    st.caption("Related alerts in the same zone within 15 minutes are handled as one incident.")
    if not found:
        st.info("No incidents recorded.")
    else:
        labels = {i["id"]: f"{i['severity']} · {i['title']} · {i['zone']} · {clock(i['start'], True)}" for i in found}
        left, right = st.columns([1, 1.7])
        with left:
            picked = st.radio("Incident queue", list(labels), format_func=labels.get)
        i = next(x for x in found if x["id"] == picked)
        steps = list(dict.fromkeys(step for rule in i["rules"] for step in RECOMMENDATIONS.get(rule, [])))
        with right:
            incident_card(i)
            options = ["New", "Acknowledged", "Resolved"]
            current = statuses.get(i["id"], "New")
            chosen = st.segmented_control("Status", options, default=current, key=f"status_{i['id']}") or current
            if chosen != current:
                statuses[i["id"]] = chosen
                st.rerun()
            st.caption("Status lasts for this browser session only.")
            tab_agent, tab_actions, tab_why, tab_evidence = st.tabs(["AI agent review", "Standard playbook", "Why it fired", "Evidence"])
            with tab_agent:
                reviews = st.session_state.setdefault("reviews", {})
                key = f"{i['id']}|{','.join(i['frames'])}|{i['end']}"  # a changed incident needs a new review
                if not load_settings()[0]:
                    st.info("Add OPENAI_API_KEY to enable the AI investigator. Rule alerts and the playbook work without it.")
                elif st.button("Investigate with AI agent", type="primary"):
                    with st.spinner("The agent is searching the frame index…"):
                        try:
                            reviews[key] = investigate(i, obs, alerts)
                        except Exception as e:
                            st.error(f"AI review failed ({type(e).__name__}). The rule alert still stands; use the standard playbook.")
                if review := reviews.get(key):
                    st.markdown(f"**AI risk view: {review['risk']}** (rule severity: {i['severity']})")
                    st.write(review["assessment"])
                    for action in review["actions"]:
                        st.markdown(f"- {action}")
                    st.caption(f"Evidence cited: {', '.join(review['evidence_frames']) or 'none'} · Uncertainty: {review['uncertainty']}")
                    if review["rejected_frames"]:
                        st.warning(f"Removed frame IDs that are not in the index: {', '.join(review['rejected_frames'])}")
                    with st.expander("How the agent investigated"):
                        st.code("\n".join(review["trace"]), language="text")
            with tab_actions:
                for step in steps or ["Review the evidence frames and decide whether to escalate."]:
                    st.markdown(f"- {step}")
            with tab_why:
                for a in i["alerts"]:
                    alert_card(a)
            with tab_evidence:
                evidence = [o for o in obs if o["frame_id"] in i["frames"]]
                st.dataframe(pd.DataFrame(evidence).reindex(columns=["timestamp", "frame_id", "description", "altitude_m"]), hide_index=True)
                st.caption("Repeated sightings suggest a dwell pattern but do not prove it is the same person.")
            report = "\n".join([f"# {i['id']}: {i['title']}", f"Severity: {i['severity']}", f"Zone: {i['zone']}",
                                f"Time: {i['start']} to {i['end']}", f"Status: {statuses.get(i['id'], 'New')}", "", "## Evidence"]
                               + [f"- {o['frame_id']} {o['timestamp']}: {o['description']}" for o in evidence]
                               + ["", "## Recommended actions"] + [f"- {x}" for x in steps])
            st.download_button("Download incident report", report, f"{i['id']}.md", "text/markdown")

elif page == "Ask the analyst":
    st.title("Ask the analyst")
    st.caption("Answers come from the indexed frames and alert records.")
    st.session_state.setdefault("chat", [])
    suggestions = ["What objects were in the video?", "Show all truck events", "Summarise the video in one sentence"]
    clicked = None
    for col, question in zip(st.columns(len(suggestions)), suggestions):
        if col.button(question):
            clicked = question
    typed_question = st.chat_input("Ask about vehicles, people, alerts or zones")
    if question := (typed_question or clicked):
        try:
            answer, mode = answer_question(question, obs, alerts)
        except Exception as e:
            answer, mode = f"The analyst could not answer: {e}", "error"
        st.session_state.chat += [{"role": "user", "content": question},
                                  {"role": "assistant", "content": answer, "mode": mode}]
    for message in st.session_state.chat:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])
            if message.get("mode"):
                st.caption(f"Answer mode: {message['mode']}")

elif page == "Data & setup":
    st.title("Data & setup")
    st.subheader("Demo scenario")
    if st.button("Load / refresh demo scenario", type="primary"):
        try:
            n, count = ingest(DEMO_FRAMES)
            st.session_state.flash = f"Processed {n} demo frames and generated {count} alerts."
            st.rerun()
        except Exception as e:
            st.error(f"Demo loading failed: {e}")

    st.subheader("Upload your own frames")
    st.caption("CSV or JSON. Required: frame_id, timestamp (ISO), description. Optional: zone, latitude, longitude, altitude_m, drone_status.")
    uploaded = st.file_uploader("Upload CSV or JSON", type=["csv", "json"])
    if uploaded:
        try:
            if uploaded.name.lower().endswith(".csv"):
                data = pd.read_csv(uploaded).to_dict(orient="records")
            else:
                payload = json.load(uploaded)
                data = payload if isinstance(payload, list) else payload.get("frames", [])
            data = [{k: v for k, v in row.items() if not (pd.api.types.is_scalar(v) and pd.isna(v))} for row in data]
            required = {"frame_id", "timestamp", "description"}
            bad = [i + 1 for i, row in enumerate(data) if not required <= row.keys()]
            if not data:
                st.error("The file contains no frames.")
            elif bad:
                st.error(f"Rows missing required fields: {bad[:10]}")
            else:
                st.dataframe(pd.DataFrame(data).head(10), hide_index=True)
                if st.button("Process uploaded frames"):
                    n, count = ingest(data)
                    st.session_state.flash = f"Processed {n} frames; {count} alerts generated."
                    st.rerun()
        except Exception as e:
            st.error(f"Could not process the upload: {e}")

    st.subheader("Reset")
    confirm = st.checkbox("I understand this deletes all stored observations and alerts")
    if st.button("Clear all data", disabled=not confirm):
        clear_all()
        st.session_state.chat = []
        st.session_state.flash = "Database cleared."
        st.rerun()

else:
    st.title("How it works")
    st.code("Frame text + telemetry -> structured observation -> SQLite frame index\n"
            "                       -> rule engine -> evidence-linked alerts\n"
            "                       -> dashboard, replay, search and analyst", language="text")
    st.subheader("Alert policy")
    st.dataframe(pd.DataFrame([
        ["RESTRICTED_ZONE_PERSON", "HIGH", "Person in restricted yard or fuel storage"],
        ["NIGHT_ACTIVITY", "HIGH", "Person standing, waiting or loitering 22:00–05:00"],
        ["ZONE_DWELL_TIME", "HIGH", "Person seen for 5+ minutes in one zone, no gap over 10 minutes"],
        ["NIGHT_VEHICLE", "MEDIUM", "Vehicle approaching or entering 22:00–05:00"],
        ["ALTITUDE_LIMIT", "HIGH", "Drone altitude above 120 m"],
        ["URGENT_ACTIVITY_CUE", "MEDIUM", "Description includes an urgent activity cue"],
    ], columns=["Rule ID", "Severity", "Condition"]), hide_index=True)
    st.subheader("Limitations")
    st.markdown("""
- Frames are text descriptions; there is no image detector yet.
- Identity is matched on description and zone, not visual re-identification.
- Dwell time is inferred from repeated sightings.
- SQLite suits a demo; many drones would need a server database and a message queue.
""")

st.divider()
st.caption("SentinelX · Demonstration prototype using simulated data")