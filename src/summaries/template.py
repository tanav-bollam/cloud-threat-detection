"""Deterministic summary built straight from the facts: the fallback when no model is available or its text fails the checks."""
from __future__ import annotations

from src import reporting

MAX_ITEMS = 8
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_MEANING = {
    "Reconnaissance": "information gathering about the environment", "Initial Access": "someone getting into the account",
    "Execution": "code or workloads being run", "Persistence": "a way to keep access being set up", "Privilege Escalation": "permissions being raised",
    "Stealth": "activity being hidden", "Defense Impairment": "logging or security controls being weakened", "Credential Access": "credentials being targeted",
    "Discovery": "the environment being explored", "Lateral Movement": "movement to other roles or systems", "Collection": "data being gathered",
    "Exfiltration": "data being moved out", "Impact": "resources or data being damaged or abused",
}


def _when(a: dict) -> str:
    return a["first"][11:19] if len(a.get("first", "")) >= 19 else a.get("first", "")


def render(facts: dict) -> dict:
    alerts = facts.get("alerts", [])
    chosen = alerts
    if len(alerts) > MAX_ITEMS:
        keep = sorted(alerts, key=lambda a: (-_SEV_RANK.get(a.get("severity"), 0), a["first"]))[:MAX_ITEMS]
        chosen = [a for a in alerts if a in keep]
    items = []
    for a in chosen:
        times = f" ({a['count']} times)" if a.get("count", 1) > 1 else ""
        src = f" from {a['source_ip']}" if a.get("source_ip") else ""
        items.append({"text": f"{_when(a)} UTC, {a.get('identity', 'unknown identity')}{src}: {a.get('title')}{times}.", "alerts": [a["ref"]]})
    chain = facts.get("tactic_chain", [])
    who = ", ".join(facts.get("identities", [])[:3]) or "an unknown identity"
    meaning = [_MEANING[t] for t in chain if t in _MEANING]
    why = f"{facts['severity']} severity, risk {facts['risk_score']:.0f}/100."
    if meaning:
        why += " The alerts point to " + "; ".join(meaning[:5]) + "."
    headline = f"{facts['severity']}: " + (f"{' → '.join(chain[:5])} involving {who}" if chain else f"alerts involving {who}")
    techniques = [t["id"] for t in facts.get("techniques", [])]
    steps = reporting.recommended_steps(techniques, chain)[:4]
    total = len(alerts) + facts.get("alert_groups_omitted", 0)
    if total > len(chosen):
        why += f" Only {len(chosen)} of {total} alert groups are listed here."
    return {"headline": headline[:200], "summary": items or [{"text": "No alerts are attached to this incident.", "alerts": []}],
            "why_it_matters": why, "check_first": steps}
