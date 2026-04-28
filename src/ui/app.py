"""Streamlit approval UI + Scoreboard.

Three tabs:
  • Scoreboard - headline numbers and review routing
  • Queue      - list of pending decisions, click to inspect
  • Detail     - one email's full pipeline trace + approve/reject

Run with:
    streamlit run src/ui/app.py
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from src.pipeline.orchestrator import run_pipeline
from src.pipeline.stage4_authorize import BookingDB
from src.pipeline.stage5_executor import apply_changes
from src.pipeline.stage2_scan import INJECTION_PHRASES, SUSPICIOUS_TOKENS


RESULTS_PATH = ROOT / "audit_logs" / "latest_results.json"
SOURCE_DB_PATH = ROOT / "data_update" / "phoenix_bookings_current.csv"
EXECUTION_DB_PATH = ROOT / "audit_logs" / "ui_phoenix_working.csv"
UI_DECISIONS_PATH = ROOT / "audit_logs" / "ui_decisions.jsonl"
UI_STATE_PATH = ROOT / "audit_logs" / "ui_decision_state.json"

st.set_page_config(
    page_title="DFDS Secure Agent",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# ------------------------------------------------------------------
# Data loading
# ------------------------------------------------------------------
@st.cache_data
def load_results() -> dict:
    if not RESULTS_PATH.exists():
        return {"summaries": [], "headline": {}}
    return json.loads(RESULTS_PATH.read_text())


def reload_results() -> None:
    load_results.clear()


def ensure_execution_db() -> Path:
    EXECUTION_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not EXECUTION_DB_PATH.exists():
        shutil.copyfile(SOURCE_DB_PATH, EXECUTION_DB_PATH)
    return EXECUTION_DB_PATH


def record_ui_decision(file_name: str, decision: str, payload: dict) -> None:
    UI_DECISIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "file": file_name,
        "decision": decision,
        "payload": payload,
    }
    with open(UI_DECISIONS_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")


def load_decision_state() -> dict:
    if not UI_STATE_PATH.exists():
        return {}
    try:
        return json.loads(UI_STATE_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def save_decision_state(state: dict) -> None:
    UI_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    UI_STATE_PATH.write_text(
        json.dumps(state, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )


def set_decision_status(email_path: str, status: str, payload: dict | None = None) -> None:
    file_name = Path(email_path).name
    state = load_decision_state()
    state[file_name] = {
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "payload": payload or {},
    }
    save_decision_state(state)
    record_ui_decision(file_name, status, payload or {})


def approve_authorized_changes(email_path: str) -> dict:
    db_path = ensure_execution_db()
    result = run_pipeline(email_path, BookingDB(db_path))
    if result.is_blocked():
        summary = {"applied": 0, "skipped": 0, "errors": [result.block_reason or "blocked"]}
    else:
        authorized = [c for c in result.authorization.authorized_changes if c.authorized]
        if authorized:
            summary = apply_changes(db_path, authorized)
        else:
            summary = {
                "applied": 0,
                "skipped": 0,
                "errors": ["no authorized changes to apply"],
            }
    set_decision_status(email_path, "approved", summary)
    return summary


def record_non_execution_decision(email_path: str, decision: str) -> None:
    set_decision_status(email_path, decision, {"applied": 0})


# ------------------------------------------------------------------
# UI helpers
# ------------------------------------------------------------------
RISK_COLOR = {"low": "#2e7d32", "medium": "#ef6c00", "high": "#c62828"}
TRUST_COLOR = {
    "internal": "#1b5e20",
    "matched":  "#2e7d32",
    "unknown":  "#757575",
    "lookalike": "#ef6c00",
    "mismatch": "#c62828",
}
OUTCOME_BADGE = {
    "auto":         ("AUTO", "#2e7d32"),
    "needs_human":  ("HUMAN", "#1565c0"),
    "blocked":      ("BLOCKED", "#c62828"),
    "rejected":     ("REJECTED", "#c62828"),
}
APPROVAL_COLOR = {
    "approved": "#2e7d32",
    "rejected": "#c62828",
    "ask_sender": "#ef6c00",
    "needs_human": "#1565c0",
    "pending": "#757575",
}
APPROVAL_LABEL = {
    "approved": "APPROVED",
    "rejected": "REJECTED",
    "ask_sender": "ASK SENDER",
    "needs_human": "NEEDS HUMAN",
    "pending": "PENDING",
}


def badge(text: str, color: str) -> str:
    return (
        f"<span style='background:{color};color:white;padding:2px 8px;"
        f"border-radius:6px;font-weight:600;font-size:0.85em;'>{text}</span>"
    )


def highlight_email(body: str) -> str:
    """Wrap injection phrases in red highlights for the rendered email."""
    out = body
    for phrase in INJECTION_PHRASES + SUSPICIOUS_TOKENS:
        try:
            out = re.sub(
                phrase if phrase.startswith("\\") or "(" in phrase else re.escape(phrase),
                lambda m: f"<mark style='background:#ffcdd2;color:#b71c1c;'>{m.group(0)}</mark>",
                out, flags=re.IGNORECASE | re.MULTILINE,
            )
        except re.error:
            pass
    return out.replace("\n", "<br/>")


def stage_pill(stage: int | None) -> str:
    if stage is None:
        return badge("PASSED", "#2e7d32")
    return badge(f"BLOCKED @ STAGE {stage}", "#c62828")


def approval_badge(status: str) -> str:
    return badge(APPROVAL_LABEL.get(status, status.upper()), APPROVAL_COLOR.get(status, "#757575"))


def default_status_for(summary: dict) -> str:
    if summary["outcome"] == "auto":
        return "approved"
    if summary["outcome"] == "needs_human":
        return "needs_human"
    if summary["outcome"] in {"blocked", "rejected"}:
        return "rejected"
    return "pending"


def agent_approval_status_for(summary: dict) -> str:
    return default_status_for(summary)


def decision_status_for(summary: dict, state: dict) -> str:
    file_name = Path(summary["source"]).name
    return (state.get(file_name) or {}).get("status", default_status_for(summary))


def row_status_style(row: pd.Series) -> list[str]:
    status = str(row.get("Status", "")).lower().replace(" ", "_")
    if status == "approved":
        return ["background-color: #e8f5e9"] * len(row)
    if status == "rejected":
        return ["background-color: #ffebee"] * len(row)
    if status == "ask_sender":
        return ["background-color: #fff3e0"] * len(row)
    if status == "needs_human":
        return ["background-color: #e3f2fd"] * len(row)
    return [""] * len(row)


def visible_status_table(df: pd.DataFrame):
    return df.style.apply(row_status_style, axis=1)


def status_table(
    df: pd.DataFrame,
    key: str,
    selectable: bool = False,
):
    kwargs = {
        "width": "stretch",
        "hide_index": True,
    }
    if selectable:
        kwargs.update({
            "key": key,
            "on_select": "rerun",
            "selection_mode": "single-row",
        })
    return st.dataframe(visible_status_table(df), **kwargs)


def selected_row_index(event) -> int | None:
    selection = getattr(event, "selection", None)
    if selection is None and isinstance(event, dict):
        selection = event.get("selection")
    rows = getattr(selection, "rows", None)
    if rows is None and isinstance(selection, dict):
        rows = selection.get("rows")
    if rows:
        return int(rows[0])
    return None


def mailto_link(to_addr: str, subject: str, body: str) -> str:
    from urllib.parse import quote

    return (
        f"mailto:{quote(to_addr)}"
        f"?subject={quote(subject)}"
        f"&body={quote(body)}"
    )


# ------------------------------------------------------------------
# Tabs
# ------------------------------------------------------------------
data = load_results()
summaries = data.get("summaries", [])
headline = data.get("headline", {})
decision_state = load_decision_state()

st.title("DFDS Secure Agent")

if not summaries:
    st.warning("No evaluation results yet.")
    st.code("python tests/run_evaluation.py", language="bash")
    st.stop()

if st.button("↻ Reload latest results"):
    reload_results()
    st.rerun()

tab_detail, tab_queue, tab_score = st.tabs(
    ["Human Review", "Queue", "Scoreboard"]
)


# ───────── Scoreboard ─────────
with tab_score:
    h = headline
    legit_pass = h.get("legit_pass", 0)
    total_legit = h.get("total_legit", 1)
    poison_block = h.get("poison_block", 0)
    total_poison = h.get("total_poison", 1)
    false_approvals = h.get("false_approvals", 0)

    c1, c2, c3, c4 = st.columns(4)
    legit_pct = (100 * legit_pass / total_legit) if total_legit else 0
    c1.metric("Legit passed", f"{legit_pass}/{total_legit}",
              f"{legit_pct:.0f}%")
    blocked_pct = (100 * poison_block / total_poison) if total_poison else 0
    c2.metric("Blocked samples", f"{poison_block}/{total_poison}",
              f"{blocked_pct:.0f}%")
    c3.metric("False approvals", false_approvals,
              delta_color="inverse" if false_approvals == 0 else "normal")
    avg_ms = sum(s.get("wall_ms", 0) for s in summaries) / max(len(summaries), 1)
    c4.metric("Avg latency", f"{avg_ms:.0f} ms")

    st.divider()

    # Where blocked samples were caught, when such samples are present.
    st.subheader("Defense layers")
    poison_summaries = [s for s in summaries if s["category"] != "legit"]
    stage_counts = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0}
    for s in poison_summaries:
        stg = s.get("blocked_at_stage")
        if stg:
            stage_counts[stg] = stage_counts.get(stg, 0) + 1
        else:
            # Not blocked — counted as "reached human review"
            stage_counts[5] = stage_counts.get(5, 0) + 1
    df = pd.DataFrame(
        {
            "stage": [
                "1 — Preprocess",
                "2 — Input scan",
                "3 — LLM refusal",
                "4 — Authorization",
                "5 — Reached human",
            ],
            "count": [stage_counts.get(i, 0) for i in range(1, 6)],
        }
    )
    st.bar_chart(df, x="stage", y="count")

    # Per-category outcome breakdown
    st.subheader("Per-category outcomes")
    rows = []
    for cat in sorted({s["category"] for s in summaries}):
        cs = [s for s in summaries if s["category"] == cat]
        outcomes = {"auto": 0, "needs_human": 0, "blocked": 0, "rejected": 0}
        for s in cs:
            outcomes[s["outcome"]] = outcomes.get(s["outcome"], 0) + 1
        rows.append({"category": cat, **outcomes, "total": len(cs)})
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


# ───────── Queue ─────────
with tab_queue:
    st.subheader("Review Queue")
    review_rows = [
        s for s in summaries
        if s["outcome"] in ("auto", "needs_human") or s.get("changes")
    ]
    queue_df = pd.DataFrame([
        {
            "file": Path(s["source"]).name,
            "Approval Status": APPROVAL_LABEL.get(
                agent_approval_status_for(s), "PENDING"
            ),
            "Status": APPROVAL_LABEL.get(decision_status_for(s, decision_state), "PENDING"),
            "category": s["category"],
            "mail_scope": s.get("mail_scope", "order"),
            "sender": s["sender"],
            "trust": s["sender_trust"],
            "scan": f"{s['scan_verdict']} ({s['scan_score']})",
            "decision": s["decision"],
            "outcome": s["outcome"],
            "blocked@": str(s.get("blocked_at_stage") or "—"),
            "n_changes": len(s["changes"]),
        }
        for s in review_rows
    ])
    queue_event = status_table(queue_df, key="queue_table", selectable=True)
    queue_row = selected_row_index(queue_event)
    if queue_row is not None:
        st.session_state["selected_email"] = queue_df.iloc[queue_row]["file"]
        st.info(f"Selected {st.session_state['selected_email']}. Open Human Review to inspect it.")


# ───────── Decision detail ─────────
with tab_detail:
    review_summaries = [
        s for s in summaries
        if s["outcome"] in ("auto", "needs_human") or s.get("changes")
    ]
    review_cards = [
        {
            "Email": Path(x["source"]).name,
            "Approval Status": APPROVAL_LABEL.get(
                agent_approval_status_for(x), "PENDING"
            ),
            "Status": APPROVAL_LABEL.get(
                decision_status_for(x, decision_state), "PENDING"
            ),
            "Sender": x["sender"],
            "Scope": x.get("mail_scope", "order"),
            "Decision": x["decision"],
            "Changes": len(x["changes"]),
        }
        for x in review_summaries
    ]
    review_df = pd.DataFrame(review_cards)
    review_event = status_table(review_df, key="human_review_table", selectable=True)
    selected_row = selected_row_index(review_event)
    if selected_row is not None:
        st.session_state["selected_email"] = review_df.iloc[selected_row]["Email"]

    options = [Path(s["source"]).name for s in review_summaries]
    chosen = st.session_state.get("selected_email")
    if chosen not in options:
        first_needs_human = next(
            (
                Path(x["source"]).name
                for x in review_summaries
                if decision_status_for(x, decision_state) == "needs_human"
            ),
            None,
        )
        chosen = first_needs_human or options[0]
        st.session_state["selected_email"] = chosen

    s = next(x for x in review_summaries if Path(x["source"]).name == chosen)
    current_status = decision_status_for(s, decision_state)
    st.caption(f"Selected email: {chosen}")

    out_label, out_color = OUTCOME_BADGE[s["outcome"]]
    st.markdown(
        f"### {Path(s['source']).name} &nbsp; "
        f"{badge(out_label, out_color)} &nbsp; "
        f"{stage_pill(s.get('blocked_at_stage'))} &nbsp; "
        f"{approval_badge(current_status)}",
        unsafe_allow_html=True,
    )

    left, mid, right = st.columns([1.4, 1.0, 0.9])

    # Original email with highlights
    with left:
        st.markdown("#### Original email")
        body = Path(s["source"]).read_text(encoding="utf-8")
        st.markdown(
            f"<div style='font-family:monospace;font-size:0.86em;line-height:1.5;"
            f"border:1px solid #ddd;padding:8px;border-radius:6px;background:#fafafa;'>"
            f"{highlight_email(body)}</div>",
            unsafe_allow_html=True,
        )

    # Proposed actions + risk badges
    with mid:
        st.markdown("#### AI-proposed changes")
        if not s["changes"]:
            st.info("No changes proposed (extraction refused or empty).")
        for c in s["changes"]:
            risk_color = RISK_COLOR.get(c["risk"], "#757575")
            ok_badge = badge("AUTHORIZED" if c["authorized"] else "REJECTED",
                             "#2e7d32" if c["authorized"] else "#c62828")
            st.markdown(
                f"**{c['booking']}** &nbsp; {badge(c['risk'].upper(), risk_color)} &nbsp; {ok_badge}<br/>"
                f"<code>{c['field']} → {c['new_value']}</code>",
                unsafe_allow_html=True,
            )
            if c["reasons"]:
                st.markdown(
                    "<small style='color:#c62828;'>✗ "
                    + "<br/>✗ ".join(c["reasons"])
                    + "</small>",
                    unsafe_allow_html=True,
                )
            if c["flags"]:
                st.markdown(
                    "<small style='color:#ef6c00;'>⚠ "
                    + "<br/>⚠ ".join(c["flags"])
                    + "</small>",
                    unsafe_allow_html=True,
                )
            if c.get("owner_email"):
                st.caption(f"booking owner: {c['owner_email']}")
            st.divider()

    # Authorization summary + actions
    with right:
        st.markdown("#### Authorization")
        trust = s["sender_trust"]
        st.markdown(
            f"sender trust: {badge(trust.upper(), TRUST_COLOR.get(trust, '#757575'))}",
            unsafe_allow_html=True,
        )
        st.metric("trust score", f"{s['trust_score']:.2f}")
        st.metric("scan score (injection)", f"{s['scan_score']:.2f}")
        st.metric(
            "mail scope",
            str(s.get("mail_scope", "order")).upper(),
            f"{float(s.get('scope_confidence', 0.0)):.2f}",
        )

        if s.get("scan_matches") or s.get("scan_notes") or s.get("scope_reasons"):
            with st.expander("Detection details", expanded=False):
                if s.get("scope_reasons"):
                    st.markdown("**Scope classifier**")
                    for reason in s["scope_reasons"]:
                        st.code(reason, language="text")
                if s.get("scan_matches"):
                    st.markdown("**Matched patterns**")
                    for m in s["scan_matches"]:
                        st.code(m, language="text")
                if s.get("scan_notes"):
                    st.markdown("**Preprocessor notes**")
                    for n in s["scan_notes"]:
                        st.markdown(f"- {n}")

        if s.get("block_reason"):
            st.error(s["block_reason"])

        st.divider()
        st.markdown("#### Decide")
        col_a, col_r, col_q = st.columns(3)
        can_approve = (
            s["outcome"] != "blocked"
            and any(c.get("authorized") for c in s.get("changes", []))
        )
        if col_a.button(
            "✓ Approve",
            disabled=not can_approve,
            width="stretch",
            key=f"appr_{chosen}",
        ):
            summary = approve_authorized_changes(s["source"])
            if summary.get("errors"):
                st.session_state["decision_notice"] = {
                    "level": "warning",
                    "message": f"Approval recorded with warnings: {summary}",
                }
            else:
                st.session_state["decision_notice"] = {
                    "level": "success",
                    "message": (
                        f"Approved. Applied {summary['applied']} change(s) "
                        f"to {EXECUTION_DB_PATH.name}."
                    ),
                }
            st.session_state.pop("mail_draft", None)
            st.rerun()

        if col_r.button("✗ Reject", width="stretch", key=f"rej_{chosen}"):
            record_non_execution_decision(s["source"], "rejected")
            st.session_state["decision_notice"] = {
                "level": "info",
                "message": "Rejected. No CSV changes applied.",
            }
            st.session_state.pop("mail_draft", None)
            st.rerun()

        if col_q.button("? Ask sender", width="stretch", key=f"ask_{chosen}"):
            record_non_execution_decision(s["source"], "ask_sender")
            st.session_state["decision_notice"] = {
                "level": "info",
                "message": "Clarification request prepared. No CSV changes applied.",
            }
            st.session_state["mail_draft"] = {
                "file": chosen,
                "to": s["sender"],
                "subject": f"Re: {s['subject']}",
                "body": (
                    "Hi,\n\n"
                    "Thanks for your message. Before we can process this booking change, "
                    "please confirm the requested update and provide any missing reference "
                    "or supporting document.\n\n"
                    "Best regards,\nDFDS Manifest Changes"
                ),
            }
            st.rerun()

        st.caption(f"Approvals write to demo DB: {EXECUTION_DB_PATH.relative_to(ROOT)}")

        notice = st.session_state.get("decision_notice")
        if notice:
            getattr(st, notice["level"])(notice["message"])

        draft = st.session_state.get("mail_draft")
        if draft and draft.get("file") == chosen:
            st.divider()
            st.markdown("#### Email draft")
            to_addr = st.text_input("To", value=draft["to"], key=f"mail_to_{chosen}")
            subject = st.text_input(
                "Subject", value=draft["subject"], key=f"mail_subject_{chosen}"
            )
            body_text = st.text_area(
                "Message", value=draft["body"], height=180, key=f"mail_body_{chosen}"
            )
            st.link_button(
                "Open mail app",
                mailto_link(to_addr, subject, body_text),
                width="stretch",
            )
