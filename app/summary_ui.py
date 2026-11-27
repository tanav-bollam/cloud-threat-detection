"""The "Summary" block of the Incident Investigation page: rule-built by default, rewritten by a local model only on request."""
from __future__ import annotations

import streamlit as st

from app import common as C
from src import reporting
from src import settings as S
from src.summaries import generate as G
from src.summaries import template
from src.summaries.client import OllamaClient, OllamaError
from src.summaries.facts import build_facts, fingerprint


def make_client() -> OllamaClient:
    return OllamaClient()


def _show(n: dict) -> None:
    st.markdown(f"**{C.md_escape(n['headline'])}**")
    st.markdown("\n".join(f"- {C.md_escape(i['text'])}" + (f" _({C.md_escape(', '.join(i['alerts']))})_" if i.get("alerts") else "") for i in n["summary"]))
    st.markdown(f"**Why it matters:** {C.md_escape(n['why_it_matters'])}")
    st.markdown("**Check first:**\n" + "\n".join(f"- {C.md_escape(c)}" for c in n["check_first"]))


def _refs(facts: dict) -> list[dict]:
    return [{"Ref": a["ref"], "First seen": a["first"], "Alerts": a["count"], "Severity": a["severity"], "Rule": a.get("rule"), "Title": a.get("title"),
             "Identity": a.get("identity"), "Source IP": a.get("source_ip", "")} for a in facts["alerts"]]


def _generate(cur, facts: dict, model: str) -> G.SummaryResult:
    known = [r[0] for r in cur.execute("SELECT DISTINCT identity FROM events").fetchall() if r[0]]
    try:
        client = make_client()
    except OllamaError as ex:                                  # an unusable CTD_OLLAMA_URL
        return G.SummaryResult("unavailable", "template", template.render(facts), model=model, message=str(ex), facts_fingerprint=fingerprint(facts))
    return G.summarize_facts(facts, client, model, known)


def section(cur, iid: str, report: dict) -> dict:
    """Render the block and return the narrative that belongs in the exported report."""
    cfg = S.load()
    facts = build_facts(report)
    narrative = {"source": "template", **template.render(facts)}
    st.subheader("Summary")
    key = f"llm_{iid}"
    if cfg.llm_enabled and st.button("✍ Write with the local AI model", key=f"btn_{key}",
                                     help="Runs the model chosen in Settings on this machine through Ollama. The first call loads the model and is slower."):
        with st.spinner("The local model is writing…"):
            st.session_state[key] = _generate(cur, facts, cfg.llm_model).to_dict()
    result = st.session_state.get(key) if cfg.llm_enabled else None
    if result and result["status"] == "ok":
        if result["facts_fingerprint"] == fingerprint(facts):
            narrative = {"source": "model", "model": result["model"], **result["narrative"]}
        else:
            st.info("The incident has changed since the AI summary was written, so it was discarded. Press the button to write a new one.")
    elif result:
        st.warning(C.md_escape(result["message"]))
    with st.container(border=True):
        st.caption(reporting.narrative_label(narrative))
        _show(narrative)
        with st.expander("What the alert refs (A1, A2, …) point to"):
            st.dataframe(_refs(facts), hide_index=True, width="stretch")
    if not cfg.llm_enabled:
        st.caption("A local AI model can write this instead (off by default): enable it on the Settings page.")
    return narrative
