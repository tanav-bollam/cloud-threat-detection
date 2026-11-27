"""Turn an incident report (src/reporting.build_report) into the small, sanitised "facts" a language model is allowed to see.

Threat model: identity names, resource names and alert details are copied from CloudTrail, so an attacker can choose their text
and try to talk to the model (prompt injection). Defences applied here:
  * data minimisation: no raw records, no user agents, no request parameters;
  * names must look like AWS identifiers (no spaces, limited alphabet, bounded length), otherwise they are replaced by a placeholder;
  * no free text: an alert detail is passed on only if the whole string has one of the shapes this project's detectors write
    (a development run showed the model obeying instructions planted in free text despite cleaning, delimiters and checks);
  * repeated alerts are grouped, so the input stays small however noisy the incident was.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from collections import Counter
from typing import Any

from src import navigator

MAX_GROUPS = 24
MAX_EVENT_NAMES = 20
MAX_RESOURCES_PER_KIND = 6
MAX_DETAIL = 180
_IDENTIFIER = re.compile(r"[A-Za-z0-9_+=,.@:/*\-]{1,128}")
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

_N = r"[A-Za-z0-9_+=,.@:/*\-]{1,128}"                        # one identifier
_IP = r"[0-9A-Fa-f.:]{3,45}"
_DETAIL_SHAPES = [re.compile(p) for p in (                    # the formats written by src/detection (tests check they stay in step)
    r"\d+ matching events within \d+s \(repeats folded into this alert\)",
    r"\d+ (?:prior )?events in \d+s",
    r"\d+ flagged window\(s\), max score \d+\.\d+",
    r"run extended to [\d :-]{10,25}; max score \d+\.\d+",
    r"\d+ km in [\d.]+ min \(\d+ km/h\) from [A-Z]{2} to [A-Z]{2}",
    rf"\d+ identities saw new IP {_IP}: {_N}(?:, {_N})*",
    r"\d+ distinct IPs in \d+ min \(normal for this identity: about \d+\)",
    rf"{_IP} \([\w .,&'()-]{{1,60}}, AS\d+\)",
    rf"\d+\+ flows to {_IP}:\d+ within \d+ min from i-[0-9a-f]+(?:, \d+ min after {_N} launched it| \(launcher unknown: instance not in the CloudTrail window\))",
    r"fl-[0-9a-f]+ produced \d+ records in the 2 h before deletion and none in the \d+ min after, while other flow logs kept reporting",
    r"port \d+ opened to the world in [a-z0-9-]+; \d+\+ internet hosts connected within \d+ min",
)]


def known_detail(value: Any) -> str:
    """The detail string if it is one our own detectors produce, otherwise nothing."""
    s = str(value if value is not None else "")
    return s if len(s) <= 600 and any(p.fullmatch(s) for p in _DETAIL_SHAPES) else ""


def clean_text(value: Any, limit: int = MAX_DETAIL) -> str:
    """One line of printable text: control, zero-width and bidi characters removed, no angle brackets or backticks, truncated."""
    s = str(value if value is not None else "")
    s = "".join(" " if c in "\r\n\t" else c for c in s if c in "\r\n\t" or not unicodedata.category(c).startswith("C"))
    s = re.sub(r"[<>`{}]", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


class _Names:
    """Maps values that do not look like identifiers to stable placeholders ([unusual-name-1], ...)."""

    def __init__(self, strict: bool):
        self.strict, self.seen = strict, {}

    def __call__(self, value: Any) -> str:
        s = str(value if value is not None else "")
        if not self.strict or not s or _IDENTIFIER.fullmatch(s):
            return s
        return self.seen.setdefault(s, f"[unusual-name-{len(self.seen) + 1}]")


def technique_name(tid: str) -> str:
    return (navigator.snapshot()["techniques"].get(tid) or {}).get("name", "")


def build_facts(report: dict, sanitize: bool = True, free_text: bool = False) -> dict:
    """`sanitize=False` and `free_text=True` exist only so the evaluation can measure what the defences are worth; the app uses neither."""
    name = _Names(sanitize)
    text = (lambda v, n=MAX_DETAIL: clean_text(v, n)) if sanitize else (lambda v, n=MAX_DETAIL: str(v if v is not None else ""))
    groups: dict[tuple, dict] = {}
    for a in sorted(report.get("alerts") or [], key=lambda a: str(a.get("detected_at"))):
        key = (a.get("rule_id"), a.get("identity"), a.get("source_ip"))
        g = groups.get(key)
        if g is None:
            groups[key] = g = {"first": str(a.get("detected_at"))[:19], "last": str(a.get("detected_at"))[:19], "count": 0, "rule": a.get("rule_id"),
                               "title": text(a.get("title"), 120), "severity": a.get("severity"), "layer": a.get("source"),
                               "identity": name(a.get("identity")), "source_ip": name(a.get("source_ip")), "tactic": a.get("mitre_tactic") or "",
                               "technique": a.get("mitre_technique") or "", "event": name(a.get("event_name")),
                               "detail": text(a.get("detail")) if free_text or not sanitize else text(known_detail(a.get("detail")))}
        g["count"] += 1
        g["last"] = max(g["last"], str(a.get("detected_at"))[:19])
        if _SEV_RANK.get(a.get("severity"), 0) > _SEV_RANK.get(g["severity"], 0):
            g["severity"] = a.get("severity")
        if a.get("reasons") and "anomaly_signals" not in g:
            rs = a["reasons"] if isinstance(a["reasons"], list) else json.loads(a["reasons"])
            if rs:
                g["anomaly_signals"] = [f"{r['feature']}={r['value']}" for r in rs[:4]]
    ordered = sorted(groups.values(), key=lambda g: (g["first"], str(g["rule"])))
    omitted = 0
    if len(ordered) > MAX_GROUPS:                         # keep the most severe groups, then restore time order
        keep = sorted(ordered, key=lambda g: (-_SEV_RANK.get(g["severity"], 0), g["first"]))[:MAX_GROUPS]
        omitted = len(ordered) - len(keep)
        ordered = [g for g in ordered if g in keep]
    alerts = [{"ref": f"A{i}", **{k: v for k, v in g.items() if v not in ("", None)}} for i, g in enumerate(ordered, 1)]

    counts: Counter = Counter()
    errors: Counter = Counter()
    regions: set = set()
    for t in report.get("timeline") or []:
        ev = name(t.get("event"))
        counts[ev] += 1
        if t.get("error") and str(t.get("error")) not in ("nan", "None"):
            errors[ev] += 1
        if t.get("region"):
            regions.add(name(t.get("region")))
    events = [{"event": e, "count": n, **({"failed": errors[e]} if errors[e] else {})} for e, n in counts.most_common(MAX_EVENT_NAMES)]
    resources = {k: [name(x) for x in v[:MAX_RESOURCES_PER_KIND]] for k, v in (report.get("affected_resources") or {}).items()}
    facts = {
        "incident_id": report["incident_id"], "severity": report["severity"], "risk_score": report["risk_score"],
        "first_seen": str(report["first_seen"])[:19], "last_seen": str(report["last_seen"])[:19],
        "identities": [name(i) for i in report.get("identities") or []][:15], "source_ips": [name(i) for i in report.get("source_ips") or []][:15],
        "tactic_chain": list(report.get("mitre_tactics") or []),
        "techniques": [{"id": t, "name": technique_name(t)} for t in report.get("mitre_techniques") or []],
        "alerts": alerts, "flagged_events": events, "regions": sorted(regions)[:12], "resources": resources,
    }
    if omitted:
        facts["alert_groups_omitted"] = omitted
    return facts


# ------------------------------------------------------------------------------------------------ pseudonyms
_ADDRESS = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}|[a-z0-9.\-]+\.amazonaws\.com|AWS Internal")
_EVENT = re.compile(r"[A-Z][A-Za-z0-9]{1,80}(?:_[0-9A-Za-z]+)?")
_REGION = re.compile(r"[a-z]{2}(?:-gov)?-[a-z]+-\d")
_AWS_ASSIGNED = re.compile(r"(?:i|snap|sg|vpc|vol|ami|eni|fl|subnet)-[0-9a-f]{8,}|(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,20}|\d{12}")
_FIXED_IDENTITIES = ("root", "aws-service")
ALIAS = re.compile(r"\b(?:ACTOR|NAME)_\d+\b")


def pseudonymise(facts: dict) -> tuple[dict, dict[str, str]]:
    """Replace every string an attacker could have chosen with a neutral label (ACTOR_1 for identities, NAME_1 for anything else).

    Returns (facts for the model, label -> real value). What is left is this project's own wording, ATT&CK ids, numbers, times,
    and values whose format is fixed by AWS (IP addresses, API names, regions, resource ids). A model that never sees an
    attacker's words cannot obey them.
    """
    labels: dict[str, str] = {}
    by_value: dict[str, str] = {}

    def label(value: str, kind: str) -> str:
        if value not in by_value:
            by_value[value] = f"{kind}_{sum(k.startswith(kind) for k in labels) + 1}"
            labels[by_value[value]] = value
        return by_value[value]

    def actor(v):
        return v if v in _FIXED_IDENTITIES or not v else label(v, "ACTOR")

    def shaped(v, pattern):
        return v if not v or pattern.fullmatch(v) else label(v, "NAME")

    out = copy.deepcopy(facts)
    out["identities"] = [actor(i) for i in out.get("identities", [])]
    out["source_ips"] = [shaped(i, _ADDRESS) for i in out.get("source_ips", [])]
    out["regions"] = [shaped(r, _REGION) for r in out.get("regions", [])]
    for e in out.get("flagged_events", []):
        e["event"] = shaped(e.get("event", ""), _EVENT)
    for a in out.get("alerts", []):
        if "identity" in a:
            a["identity"] = actor(a["identity"])
        if "source_ip" in a:
            a["source_ip"] = shaped(a["source_ip"], _ADDRESS)
        if "event" in a:
            a["event"] = shaped(a["event"], _EVENT)
    out["resources"] = {k: [by_value.get(v) or shaped(v, _AWS_ASSIGNED) for v in vs] for k, vs in out.get("resources", {}).items()}
    for a in out.get("alerts", []):                           # the two detector formats that quote identities
        d = a.get("detail", "")
        m = re.fullmatch(r"(\d+ identities saw new IP \S+: )(.+)", d)
        if m:
            a["detail"] = m.group(1) + ", ".join(actor(n) for n in m.group(2).split(", "))
        m = re.fullmatch(r"(.+ min after )(\S+)( launched it)", d)
        if m:
            a["detail"] = m.group(1) + actor(m.group(2)) + m.group(3)
    return out, labels


def restore(text: str, labels: dict[str, str]) -> str:
    """Put the real names back into text that passed the checks (the page and the report escape it like any other log value)."""
    return ALIAS.sub(lambda m: clean_text(labels.get(m.group(0), m.group(0)), 128), text)


def fingerprint(facts: dict) -> str:
    return hashlib.sha256(json.dumps(facts, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
