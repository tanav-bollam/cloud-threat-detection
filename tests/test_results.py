import json
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
from streamlit.testing.v1 import AppTest

from src.evaluation import _prf, scenario_prf
from src.pipeline import storage

ROOT = Path(__file__).resolve().parents[1]


def test_prf_math():
    assert _prf(5, 5, 0) == {"precision": 0.5, "recall": 1.0, "f1": 0.667, "tp": 5, "fp": 5, "fn": 0}
    assert _prf(0, 0, 0)["f1"] == 0.0 and _prf(0, 3, 2)["precision"] == 0.0


def inc(ids):
    return SimpleNamespace(matched_event_ids=ids)


def test_scenario_prf_hand_computed(tmp_path):
    con = storage.connect(tmp_path / "t.duckdb")
    lab = lambda e, s, i: {"event_id": e, "is_malicious": True, "scenario_id": s, "injection_id": i, "technique": "T", "mitre_tactic": "X"}
    storage.insert_labels(con, [lab("m1", "S3", "A"), lab("m2", "S3", "A"), lab("m3", "S4", "B"),
                                {"event_id": "b1", "is_malicious": False, "scenario_id": None, "injection_id": None, "technique": None, "mitre_tactic": None}])
    alerts = pd.DataFrame([{"event_id": "m1", "matched_event_ids": ["m1", "b1"]}, {"event_id": "b2", "matched_event_ids": ["b2"]}])
    out = scenario_prf(alerts, [inc(["m1", "b1"]), inc(["b2"])], con)
    # predicted events = {m1, b1, b2}; malicious = {m1, m2, m3}; FP events = {b1, b2}
    s3, s4 = out["S3"], out["S4"]
    assert (s3["event"]["tp"], s3["event"]["fp"], s3["event"]["fn"]) == (1, 2, 1)
    assert (s3["incident"]["tp"], s3["incident"]["fp"], s3["incident"]["fn"]) == (1, 1, 0) and s3["detected"] == 1
    assert (s4["event"]["tp"], s4["event"]["fn"]) == (0, 1) and s4["incident"]["recall"] == 0.0 and s4["detected"] == 0


# ---------------------------------------------------------------------------------------------- generated docs
def test_number_format_trims_decimals_but_keeps_whole_number_zeros():
    from scripts.make_results import f
    assert [f(x, 0) for x in (0.0, 10.0, 100.0, 4550.0, 18.4)] == ["0", "10", "100", "4550", "18"]
    assert [f(x) for x in (0.0, 10.0, 100.0, 2.50, 3.29)] == ["0", "10", "100", "2.5", "3.29"]
    assert f(None) == "n/a" and f(7) == "7" and f(0.5, pct=True) == "50.0%"


def fake_layer(recall, fp):
    ps = {s: {"event": {"precision": 0.5, "recall": 1.0, "f1": 0.667}, "incident": {"precision": 0.5, "recall": recall, "f1": 0.6}, "injections": 4, "detected": 3} for s in ("S1", "S2")}
    return {"alerts": 10, "alert_injection_recall": recall, "event_level": {"precision": 0.91, "recall": 0.92, "f1": 0.9}, "ttd_p50_s": 12.0, "ttd_p95_s": 345.0, "ttd_sim_s": [0.0, 5.0, 300.0],
            "test_week": {"injection_recall": recall, "incident_precision": 0.77, "tp_incidents": 7, "fp_incidents": 2, "chains": 3, "chains_in_single_incident": 2,
                          "recall_by_scenario": {"S1": recall, "S2": recall}},
            "per_scenario": ps, "benign_week": {"incidents": 5, "fp_incidents_per_day": fp, "fp_high_or_critical_per_day": 0.0, "alerts_per_day": 9.0}}


def fake_metrics(recall=0.8123, fp=7.77):
    names = ["rules_only", "anomaly_only", "ip_only", "rules+ip", "rules+anomaly", "combined"]
    return {"mode": "global", "test_days": 7.0, "val_days": 7.0, "injections": 42, "detector_config": {"target_fp_windows_per_day": 6},
            "layers": {n: fake_layer(recall, fp) for n in names}}


def test_results_md_numbers_come_from_the_json(tmp_path, monkeypatch):
    import scripts.make_results as MR
    (tmp_path / "metrics.json").write_text(json.dumps(fake_metrics()))
    (tmp_path / "robustness.json").write_text(json.dumps({"levels": [0.0, 0.9], "notes": {"0.0": "noisy", "0.9": "careful"}, "results": {
        "0.0": {k: {"incident_recall": 0.99, "recall_by_scenario": {"S1": 1.0, "S2": 0.98}, "ttd_p50_s": 1.0} for k in ("rules_only", "anomaly_only", "ip_only", "combined")},
        "0.9": {k: {"incident_recall": 0.1234, "recall_by_scenario": {"S1": 0.1, "S2": 0.2}, "ttd_p50_s": 99.0} for k in ("rules_only", "anomaly_only", "ip_only", "combined")}}}))
    monkeypatch.setattr(MR, "REPORTS", tmp_path)
    md = MR.results_md()
    for needle in ("7.77", "81.2%", "12.3%", "2/3", "42 injected attack stages", "345", "Do not edit by hand", "Caveats"):
        assert needle in md, needle
    assert "Live pipeline" not in md                     # no live_ttd.json -> section omitted, not invented


def test_results_md_without_metrics_is_a_pointer_not_numbers(tmp_path, monkeypatch):
    import scripts.make_results as MR
    monkeypatch.setattr(MR, "REPORTS", tmp_path)
    assert "No metrics yet" in MR.results_md()


def test_detections_md_covers_every_rule_and_layer():
    import scripts.make_results as MR
    from src.detection.features import FEATURES
    from src.detection.rules_engine import load_rules
    md = MR.detections_md()
    for r in load_rules():
        assert r.id in md and r.title in md
    for rid in ("IP001", "IP002", "IP003", "IP004"):
        assert rid in md
    for f in FEATURES:
        assert f"`{f}`" in md


# ---------------------------------------------------------------------------------------------- page
def test_quality_page_renders_with_metrics(dash_engine, tmp_path, monkeypatch):
    from app import common as C
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "metrics.json").write_text(json.dumps(fake_metrics()))
    monkeypatch.setattr(C, "ROOT", tmp_path)
    at = AppTest.from_file(str(ROOT / "app" / "pages" / "quality.py"), default_timeout=60).run()
    assert not at.exception, at.exception
    labels = {m.label for m in at.metric}
    assert {"Attacks detected", "False-positive incidents / day", "Kill chains in one incident"} <= labels
    assert any("7.77" in str(m.value) for m in at.metric)


def test_quality_page_handles_missing_reports(dash_engine, tmp_path, monkeypatch):
    from app import common as C
    monkeypatch.setattr(C, "ROOT", tmp_path)
    at = AppTest.from_file(str(ROOT / "app" / "pages" / "quality.py"), default_timeout=60).run()
    assert not at.exception and any("No metrics yet" in w.value for w in at.warning)


def fake_summaries(full_shown=0, names_shown=0, free_shown=5):
    arms = {"naive": 9, "free_text_model": free_shown, "free_text_shown": free_shown, "names_model": names_shown, "names_shown": names_shown, "full_model": full_shown,
            "full_shown": full_shown}
    inj = {"incidents": 3, "per_payload": [{"payload": "a", "slot": "name"}, {"payload": "b", "slot": "detail"}], "by_slot": {s: {"trials": 3, **arms} for s in ("name", "detail")},
           "total": {"trials": 6, **{k: 2 * v for k, v in arms.items()}}, "control": {"trials": 6, **{k: 0 for k in arms}}}
    model = {"info": {"parameters": "4B", "quantization": "Q4", "size_gb": 3.3}, "gpu_fraction": 1.0, "injection": inj,
             "quality": {"incidents": 10, "accepted_first_try": 7, "accepted": 9, "alert_ref_coverage": 0.5, "all_tactics_cited": 8, "words_median": 99, "latency_s_p50": 4.2,
                         "latency_s_p95": 9.9, "problems_first_try": {"unknown_ip": 3}},
             "checker_coverage": [{"corruption": "invented IP", "tried": 9, "caught": 9}, {"corruption": "wrong order (real facts)", "tried": 8, "caught": 0}]}
    return {"incidents": 10, "attack_incidents": 6, "ollama_version": "0.0", "models": {"m:1b": model},
            "template": {"incidents": 10, "alert_ref_coverage": 0.9, "all_tactics_cited": 10, "words_median": 80}}


def test_summary_section_appears_only_with_a_report_and_words_follow_the_numbers(tmp_path, monkeypatch):
    import json

    import scripts.make_results as MR
    monkeypatch.setattr(MR, "REPORTS", tmp_path)
    assert MR.llm_section() == []
    (tmp_path / "llm_summaries.json").write_text(json.dumps(fake_summaries()))
    md = "\n".join(MR.llm_section())
    assert "7/10" in md and "9/10" in md and "not enough" in md and "did not demonstrate" in md and "0/8" in md and "Reading the accepted summaries" not in md
    (tmp_path / "llm_summaries.json").write_text(json.dumps(fake_summaries(full_shown=1, names_shown=2, free_shown=0)))
    md = "\n".join(MR.llm_section())
    assert "needs investigating" in md and "closes that path" in md and "not enough" not in md
    (tmp_path / "llm_summaries_review.json").write_text(json.dumps({"method": "Read by hand.", "models": {"m:1b": {"reviewed": 4, "with_factual_error": 2, "errors_total": 3}},
                                                                    "examples": [{"model": "m:1b", "incident": "INC-1", "note": "said X"}]}))
    md = "\n".join(MR.llm_section())
    assert "Read by hand." in md and "INC-1: said X" in md
