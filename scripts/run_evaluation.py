"""Run every test scenario on a fresh database and write an evaluation report.

Usage:  python scripts/run_evaluation.py [--seeds N]

--seeds N additionally repeats every scenario with N different random seeds
and reports mean +/- std, so results are not an artefact of one seed.
Outputs: reports/evaluation_report.md and reports/evaluation_results.json
All numbers are computed on SIMULATED labelled data.
"""
import argparse
import json
import os
import statistics
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pipeline  # noqa: E402
from database import db  # noqa: E402
from evaluation.metrics import metrics_from_confusion  # noqa: E402
from simulator.scenarios import SCENARIOS  # noqa: E402


def pct(v):
    return "n/a" if v is None else f"{v * 100:.1f}%"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=0)
    args = ap.parse_args()

    path = os.path.join(tempfile.mkdtemp(), "eval.db")
    db.init_db(path)
    results, pooled = {}, {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    with db.session(path) as conn:
        for key in SCENARIOS:
            rid = pipeline.run_scenario(conn, key)
            m = json.loads(conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])
            alerts = [dict(a) for a in conn.execute("SELECT severity, plmn, nci, pci, score, ue_count, label FROM alerts WHERE run_id=?", (rid,))]
            results[key] = {"name": SCENARIOS[key]["name"], "metrics": m, "alerts": alerts}
            for k in pooled:
                pooled[k] += m["observation_level"][k]

        robustness = {}
        if args.seeds:
            for key in SCENARIOS:
                vals = {"detection_rate": [], "false_positive_rate": [], "accuracy": [], "precision": []}
                for s in range(args.seeds):
                    rid = pipeline.run_scenario(conn, key, seed=1000 + s)
                    m = json.loads(conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])
                    has_rogue = m["observation_level"]["tp"] + m["observation_level"]["fn"] > 0
                    for k in vals:
                        if k in ("detection_rate", "precision") and not has_rogue:
                            continue
                        if m["observation_level"][k] is not None:
                            vals[k].append(m["observation_level"][k])
                robustness[key] = {k: (statistics.mean(v), statistics.pstdev(v)) if v else None for k, v in vals.items()}

    overall = metrics_from_confusion(pooled)
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    with open(os.path.join(ROOT, "reports", "evaluation_results.json"), "w") as fh:
        json.dump({"data_source": "SIMULATED", "scenarios": results, "overall": overall, "robustness": robustness}, fh, indent=2)

    lines = ["# Evaluation report (SIMULATED data)", "",
             "> All values are computed on labelled datasets produced by this project's software simulator. "
             "They are **not** real-world measurements.", "",
             "## Observation-level results (default seeds)", "",
             "| Scenario | Obs | TP | FP | TN | FN | Detection rate | FPR | Accuracy | Precision | Recall | F1 | Cells TP/FP/FN | µs/obs |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key, r in results.items():
        o, c, t = r["metrics"]["observation_level"], r["metrics"]["cell_level"], r["metrics"]["timing"]
        lines.append(f"| {r['name']} | {o['total']} | {o['tp']} | {o['fp']} | {o['tn']} | {o['fn']} | {pct(o['detection_rate'])} | "
                     f"{pct(o['false_positive_rate'])} | {pct(o['accuracy'])} | {pct(o['precision'])} | {pct(o['recall'])} | "
                     f"{o['f1'] if o['f1'] is not None else 'n/a'} | {c['tp']}/{c['fp']}/{c['fn']} | {t['mean_us_per_observation']} |")
    o = overall
    lines.append(f"| **All (pooled)** | {o['total']} | {o['tp']} | {o['fp']} | {o['tn']} | {o['fn']} | **{pct(o['detection_rate'])}** | "
                 f"**{pct(o['false_positive_rate'])}** | **{pct(o['accuracy'])}** | **{pct(o['precision'])}** | **{pct(o['recall'])}** | {o['f1']} | | |")
    lines += ["", "## Cell-level alerts", ""]
    for key, r in results.items():
        a = ", ".join(f"{x['severity']} (PLMN {x['plmn']}, PCI {x['pci']}, score {x['score']}, {x['ue_count']} UEs, sim label {'rogue' if x['label'] else 'legit'})"
                      for x in r["alerts"]) or "none"
        lines.append(f"- **{r['name']}**: {a}")
    if robustness:
        lines += ["", f"## Robustness over {args.seeds} additional seeds (mean ± std)", "",
                  "| Scenario | Detection rate | FPR | Accuracy | Precision |", "|---|---:|---:|---:|---:|"]
        for key, rb in robustness.items():
            f = lambda v: "n/a" if v is None else f"{v[0] * 100:.1f}% ± {v[1] * 100:.1f}"  # noqa: E731
            lines.append(f"| {SCENARIOS[key]['name']} | {f(rb['detection_rate'])} | {f(rb['false_positive_rate'])} | "
                         f"{f(rb['accuracy'])} | {f(rb['precision'])} |")
    report = "\n".join(lines) + "\n"
    with open(os.path.join(ROOT, "reports", "evaluation_report.md"), "w", encoding="utf-8") as fh:
        fh.write(report)
    print(report)


if __name__ == "__main__":
    main()
