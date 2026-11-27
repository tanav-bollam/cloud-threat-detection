import json
from datetime import datetime, timedelta

import pandas as pd
import pytest

from src.detection import flow_correlation as FC
from src.generator.dataset import generate_dataset
from src.generator.flows import LiveFlowSimulator, generate_flows
from src.generator.world import load_yaml
from src.pipeline import storage
from src.pipeline.live import LiveEngine


@pytest.fixture(scope="module")
def con(tmp_path_factory):
    ds = generate_dataset(seed=21, days=2, scale=0.05, attacks=["S4", "S7"], count=8)
    c = storage.connect(str(tmp_path_factory.mktemp("f") / "f.duckdb"))
    storage.insert_events(c, ds.events)
    storage.insert_injections(c, ds.injections)
    storage.insert_flows(c, generate_flows(c, load_yaml("org.yaml"), 0))
    return c


def test_flows_generated_with_expected_shape(con):
    n, cols = con.execute("SELECT count(*), count(DISTINCT flow_log_id) FROM flows").fetchone()
    assert n > 1000 and cols >= 2
    assert con.execute("SELECT count(*) FROM flows WHERE action NOT IN ('ACCEPT','REJECT')").fetchone()[0] == 0


def test_flow_generation_is_deterministic(con):
    a = generate_flows(con, load_yaml("org.yaml"), 0)
    b = generate_flows(con, load_yaml("org.yaml"), 0)
    assert a.equals(b)


def test_each_correlation_fires_and_points_at_a_cloudtrail_event(con):
    alerts = FC.flow_alerts(con)
    by = {}
    for a in alerts:
        by.setdefault(a.rule_id, []).append(a)
    assert "FL001" in by and "FL002" in by
    ids = {r[0] for r in con.execute("SELECT event_id FROM events").fetchall()}
    assert all(a.event_id in ids for a in alerts if a.rule_id in ("FL002", "FL003"))
    assert all(a.source == "flow" for a in alerts)
    mining_launch = {r[0] for r in con.execute("SELECT event_id FROM events WHERE event_name='RunInstances'").fetchall()}
    assert all(a.event_id in mining_launch for a in by["FL001"] if not a.event_id.startswith("flow:"))


def test_no_flow_alerts_without_flows(tmp_path):
    c = storage.connect(str(tmp_path / "e.duckdb"))
    assert FC.flow_alerts(c) == []


# ------------------------------------------------------------------------------------------------ live mode
def test_live_simulator_does_not_depend_on_how_it_is_stepped():
    ds = generate_dataset(seed=21, days=1, scale=0.05, attacks=["S4", "S7"], count=3)
    events = sorted(ds.events, key=lambda e: e[0]["eventTime"])
    start = datetime(2025, 1, 6)
    cfg = load_yaml("org.yaml")

    def run(observe_first: bool, step_min: int):
        sim = LiveFlowSimulator(cfg, start, 5)
        if observe_first:                                   # the observer is far ahead of the flow clock
            for rec, lab in events:
                sim.observe(rec, lab)
        out, i, t = [], 0, start
        while t <= start + timedelta(hours=24):
            while not observe_first and i < len(events) and events[i][0]["eventTime"] <= f"{t:%Y-%m-%dT%H:%M:%SZ}":
                sim.observe(*events[i])
                i += 1
            out += sim.advance(t)
            t += timedelta(minutes=step_min)
        return pd.DataFrame(out)

    a, b, c = run(True, 10), run(False, 10), run(False, 70)
    assert len(a) > 500
    pd.testing.assert_frame_equal(a, b)
    assert len(c) > 500
    pd.testing.assert_frame_equal(a.head(len(c)), c)            # coarser steps stop at an earlier window, same records up to there


def test_live_engine_raises_each_flow_alert_once_and_joins_it_to_the_incident(tmp_path, trained):
    base, model = trained
    start = datetime(2025, 1, 13, 9)
    eng = LiveEngine(tmp_path / "live.duckdb", base, None, speed=0, scale=0.05, world_seed=9, start="2025-01-13", start_hour=9, days=1,
                     until=start + timedelta(hours=8), flows=True)
    eng.inject("S7", at=start + timedelta(hours=1))
    eng.inject("S4", at=start + timedelta(hours=4))
    eng.start()
    assert eng.wait(300) and eng.detector.error is None
    c = eng.cursor()
    got = c.execute("SELECT rule_id, count(*), count(DISTINCT event_id || cast(event_time AS VARCHAR)) FROM alerts WHERE source = 'flow' GROUP BY 1").fetchall()
    rules = {r: (n, d) for r, n, d in got}
    assert "FL001" in rules and "FL002" in rules, rules
    assert all(n == d for n, d in rules.values())
    assert c.execute("SELECT count(*) FROM alerts WHERE source = 'flow' AND incident_id IS NULL").fetchone()[0] == 0
    mixed = [json.loads(s) for (s,) in c.execute("SELECT sources FROM incidents").fetchall()]
    assert any("flow" in m and "rule" in m for m in mixed)
    assert c.execute("SELECT count(*) FROM flows").fetchone()[0] == eng.stats()["flow_records"] > 0
    eng.close()


def test_live_engine_has_no_flow_logs_unless_asked(tmp_path, trained):
    eng = LiveEngine(tmp_path / "live.duckdb", trained[0], None, speed=0, scale=0.05, world_seed=9, days=1, until=datetime(2025, 1, 13, 10))
    eng.start()
    assert eng.wait(120) and eng.cursor().execute("SELECT count(*) FROM flows").fetchone()[0] == 0
    eng.close()
