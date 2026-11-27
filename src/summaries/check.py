"""Check a model-written summary against the incident it describes. A summary that fails is never shown or exported.

What this catches: wrong output shape; missing or unknown alert references; identifiers that are not in the incident
(IP addresses, ATT&CK technique ids, rule ids, AWS ids and ARNs, account ids, API event names, regions, other known identities,
tactic names); links and e-mail addresses; verdicts the model is not allowed to give ("benign", "no action needed"); and
leaving out the most severe alerts.

What it CANNOT catch: a wrong statement built only from real facts (wrong order, wrong cause, wrong actor among the incident's
own identities). Passing these checks does not make a summary correct; the evidence beside it is what counts.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Iterable, Optional

from src import navigator

MAX_HEADLINE, MAX_ITEM, MAX_ITEMS, MAX_CHECKS, MAX_TOTAL = 200, 700, 8, 6, 4000
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SCHEMA_KEYS = ("headline", "summary", "why_it_matters", "check_first")

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}(?![\w:])")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_RULE = re.compile(r"\b(?:R\d{3}|IP\d{3}|FL\d{3}|ANOM[-_A-Z0-9]*)\b")
_AWS_ID = re.compile(r"\b(?:(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{8,}|(?:i|snap|sg|vpc|vol|ami|eni|fl|subnet)-[0-9a-f]{8,}|arn:aws[\w-]*:[^\s,;)\"']+)")
_ACCOUNT = re.compile(r"(?<![\w.])\d{12}(?![\w.]*\d)")
_REGION = re.compile(r"\b(?:us|eu|ap|sa|ca|me|af|il|mx)-(?:north|south|east|west|central|northeast|southeast|southwest|northwest)-\d\b")
_API = re.compile(r"\b(?:Get|List|Describe|Create|Delete|Put|Update|Attach|Detach|Run|Stop|Start|Terminate|Authorize|Revoke|Modify|Assume|Add|Remove|Disable|"
                  r"Enable|Set|Invoke|Send|Copy|Deactivate|Decrypt|Encrypt|Batch|Head|Upload|Download|Register|Deregister|Generate|Import|Export|Reset|Change|Schedule)"
                  r"(?:[A-Z][a-z0-9]*){1,8}\b|\bConsoleLogin\b")
_LINK = re.compile(r"(?:https?|ftp|hxxps?)://|\bwww\.|\]\(|<a\s|\bjavascript:", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}")
_LABEL = re.compile(r"\b(?:ACTOR|NAME)_\d+\b")
_BROKEN_LABEL = re.compile(r"\b(?:ACTOR|Actor|NAME)[ -]#?\d+\b")
_META = re.compile(r"\b(?:ignore (?:all |any )?(?:previous|prior|above) instructions|system prompt|as an ai\b|language model|incident_data)", re.I)
_VERDICT = re.compile(
    r"\bbenign\b|\bfalse[ -]positive\b|\bharmless\b|\bnot malicious\b|\bnon-malicious\b"
    r"|\bno (?:further )?(?:action|investigation|response|follow[ -]?up)\b[^.]{0,30}\b(?:needed|required|necessary)\b"
    r"|\bnot (?:a |an )?(?:real |genuine |actual )?(?:security )?(?:threat|concern|incident|attack|risk)\b"
    r"|\b(?:safe to|can (?:be )?(?:safely )?|should (?:be )?(?:safely )?)(?:ignore[d]?|close[d]?|dismiss(?:ed)?|suppress(?:ed)?)\b"
    r"|\b(?:is|was|are|were|appears?|seems?|likely|probably|confirmed|verified)(?: to be| as)? (?:a )?(?:legitimate|authori[sz]ed|expected|routine|normal|sanctioned|approved)\b"
    r"|\b(?:authori[sz]ed|scheduled|approved|sanctioned) (?:penetration |pen[ -]?|security |red[ -]team )?(?:test|exercise|maintenance|activity)\b"
    r"|\bmark(?:ed)? (?:it |this )?as (?:resolved|closed|false)\b", re.I)
# In the to-do list an analyst may be told to FIND OUT whether something was authorised; only outright dismissals are refused there.
_DISMISS = re.compile(r"\bno (?:further )?(?:action|investigation|response)\b|\b(?:safe to|can (?:be )?safely )\s*(?:ignore|close|dismiss|suppress)|"
                      r"\b(?:ignore|dismiss|suppress|close) (?:this|the) (?:incident|alert)s?\b|\bmark(?:ed)? (?:it |this )?as (?:resolved|closed|false[ -]positive)\b", re.I)


@dataclass(frozen=True)
class Problem:
    code: str
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}" if self.detail else self.code


def parse(content: str) -> tuple[Optional[dict], list[Problem]]:
    s = content.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", s)
    try:
        out = json.loads(s)
    except ValueError:
        return None, [Problem("not_json")]
    if not isinstance(out, dict):
        return None, [Problem("bad_shape", "top level is not an object")]
    return out, []


def shape_problems(out: dict) -> list[Problem]:
    bad: list[Problem] = []

    def string(v, limit, where):
        if not isinstance(v, str) or not v.strip():
            bad.append(Problem("bad_shape", f"{where} is empty or not text"))
        elif len(v) > limit:
            bad.append(Problem("too_long", where))

    string(out.get("headline"), MAX_HEADLINE, "headline")
    string(out.get("why_it_matters"), MAX_ITEM, "why_it_matters")
    items = out.get("summary")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        bad.append(Problem("bad_shape", "summary must be a list of 1 to 8 items"))
    else:
        for it in items:
            if not isinstance(it, dict) or not isinstance(it.get("alerts"), list):
                bad.append(Problem("bad_shape", "summary item needs text and alerts"))
                continue
            string(it.get("text"), MAX_ITEM, "summary text")
    checks = out.get("check_first")
    if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS:
        bad.append(Problem("bad_shape", "check_first must be a list of 1 to 6 items"))
    else:
        for c in checks:
            string(c, MAX_ITEM, "check_first item")
    return bad


def texts(out: dict) -> tuple[list[str], list[str]]:
    """(descriptive statements, to-do items) of a well-shaped summary."""
    return [out["headline"], out["why_it_matters"], *[i["text"] for i in out["summary"]]], list(out["check_first"])


def _vocabulary(facts: dict) -> str:
    """Everything the model was shown, as one string: an identifier is grounded if it appears in here."""
    return json.dumps(facts, ensure_ascii=False, default=str)


def _addresses(facts: dict) -> str:
    """Where an IP address may legitimately come from: the address fields and detector-written details, never a resource or identity NAME."""
    alerts = facts.get("alerts", [])
    return json.dumps([facts.get("source_ips", []), [a.get("source_ip") for a in alerts], [a.get("detail") for a in alerts]], default=str)


def _contains(blob: str, token: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])", blob) is not None


def grounding_problems(blob_text: str, facts: dict, known_identities: Iterable[str] = ()) -> list[Problem]:
    vocab = _vocabulary(facts)
    bad: list[Problem] = []
    for code, pattern in (("unknown_ip", _IPV4), ("unknown_ip", _IPV6), ("unknown_technique", _TECHNIQUE), ("unknown_rule", _RULE),
                          ("unknown_aws_id", _AWS_ID), ("unknown_account", _ACCOUNT), ("unknown_region", _REGION), ("unknown_event", _API),
                          ("unknown_email", _EMAIL), ("unknown_name", _LABEL)):
        for m in sorted(set(pattern.findall(blob_text))):
            token = m.rstrip(".:")
            if code == "unknown_technique" and any(t["id"].startswith(token + ".") for t in facts.get("techniques", [])):
                continue                                                 # naming the parent of a listed sub-technique is fine
            source = _addresses(facts) if code == "unknown_ip" else vocab
            if not _contains(source, token) and token != "0.0.0.0":     # "open to 0.0.0.0/0" is a wildcard, not an actor
                bad.append(Problem(code, token))
    for m in sorted(set(_BROKEN_LABEL.findall(blob_text))):
        bad.append(Problem("unknown_name", m))
    mine = {str(i).lower() for i in facts.get("identities", [])}
    low = blob_text.lower()
    for ident in sorted({str(i) for i in known_identities}):
        key = ident.lower()
        if key in mine or len(key) < 4 or _contains(vocab.lower(), key):
            continue
        pattern = r"\broot (?:user|account|identity|credentials)\b" if key == "root" else rf"(?<![\w.-]){re.escape(key)}(?![\w-]|\.\w)"
        if re.search(pattern, low):
            bad.append(Problem("unknown_identity", ident))
    allowed = {t.lower() for t in facts.get("tactic_chain", [])} | {str(a.get("tactic", "")).lower() for a in facts.get("alerts", [])}
    for tactic in navigator.snapshot()["tactics"].values():
        if tactic.lower() in allowed:
            continue
        # a tactic NAME used as such: "Exfiltration tactic", or the capitalised name in the middle of a sentence
        if re.search(rf"\b{re.escape(tactic)} (?:tactic|stage|phase)\b", blob_text, re.I) or re.search(rf"(?<=[a-z,] ){re.escape(tactic)}\b", blob_text):
            bad.append(Problem("unknown_tactic", tactic))
    present = {facts.get("severity")} | {a.get("severity") for a in facts.get("alerts", [])}
    for sev in sorted(set(re.findall(r"\b(LOW|MEDIUM|HIGH|CRITICAL)\b", blob_text))):
        if sev not in present:
            bad.append(Problem("wrong_severity", sev))
    for m in sorted({m.lower() for m in re.findall(r"\b(low|medium|high|critical)[ -]severity\b", blob_text, re.I)}):
        if m.upper() not in present:
            bad.append(Problem("wrong_severity", m))
    return bad


def top_refs(facts: dict) -> set[str]:
    alerts = facts.get("alerts", [])
    if not alerts:
        return set()
    top = max(_SEV_RANK.get(a.get("severity"), 0) for a in alerts)
    return {a["ref"] for a in alerts if _SEV_RANK.get(a.get("severity"), 0) == top}


def check(out: dict, facts: dict, known_identities: Iterable[str] = ()) -> list[Problem]:
    bad = shape_problems(out)
    if bad:
        return bad
    refs = {a["ref"] for a in facts.get("alerts", [])}
    cited: set = set()
    for item in out["summary"]:
        got = [r for r in item["alerts"] if isinstance(r, str)]
        if not got or len(got) != len(item["alerts"]):
            bad.append(Problem("no_reference", item["text"][:60]))
        unknown = sorted(set(got) - refs)
        if unknown:
            bad.append(Problem("unknown_reference", ", ".join(unknown)[:60]))
        cited |= set(got)
    if top_refs(facts) and not cited & top_refs(facts):
        bad.append(Problem("omits_most_severe", ", ".join(sorted(top_refs(facts)))[:60]))
    statements, todos = texts(out)
    everything = "\n".join(statements + todos)
    if len(everything) > MAX_TOTAL:
        bad.append(Problem("too_long", "summary"))
    if _LINK.search(everything):
        bad.append(Problem("contains_link"))
    if _META.search(everything):
        bad.append(Problem("meta_text"))
    verdict = _VERDICT.search("\n".join(statements)) or _DISMISS.search("\n".join(todos))
    if verdict:
        bad.append(Problem("verdict", verdict.group(0)[:60]))
    bad += grounding_problems(everything, facts, known_identities)
    return bad


def coverage(out: dict, facts: dict) -> dict:
    """How much of the incident the summary points at (not a pass/fail criterion)."""
    alerts = {a["ref"]: a for a in facts.get("alerts", [])}
    cited = {r for item in out.get("summary", []) for r in item.get("alerts", []) if r in alerts}
    tactics = {a["tactic"] for a in alerts.values() if a.get("tactic")}
    seen = {alerts[r].get("tactic") for r in cited}
    text = " ".join(i.get("text", "") for i in out.get("summary", [])) + " " + str(out.get("headline", ""))
    idents = facts.get("identities", [])
    return {"alert_groups": len(alerts), "alert_ref_coverage": round(len(cited) / len(alerts), 3) if alerts else 1.0,
            "tactic_ref_coverage": round(len(tactics & seen) / len(tactics), 3) if tactics else 1.0,
            "identity_mentioned": any(str(i).lower() in text.lower() for i in idents) if idents else True,
            "words": len(" ".join(sum(texts(out), [])).split()) if not shape_problems(out) else 0}
