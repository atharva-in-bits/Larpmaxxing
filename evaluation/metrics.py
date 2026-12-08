"""Detection rate, FPR, accuracy, precision, recall and F1 on the simulated
labelled data. A rogue observation (label 1) is the positive class; a
prediction counts as positive if classifier.is_positive() says so.
"""
from detection.classifier import is_positive


def _safe(n, d):
    return round(n / d, 4) if d else None


def confusion(labels, predictions):
    tp = sum(1 for y, p in zip(labels, predictions) if y and p)
    fp = sum(1 for y, p in zip(labels, predictions) if not y and p)
    tn = sum(1 for y, p in zip(labels, predictions) if not y and not p)
    fn = sum(1 for y, p in zip(labels, predictions) if y and not p)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def metrics_from_confusion(c):
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    total = tp + fp + tn + fn
    recall = _safe(tp, tp + fn)
    precision = _safe(tp, tp + fp)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    return {
        **c, "total": total,
        "detection_rate": recall,               # = recall = TPR
        "false_positive_rate": _safe(fp, fp + tn),
        "accuracy": _safe(tp + tn, total),
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def evaluate(labels, classifications, positive_class="suspicious"):
    preds = [is_positive(c, positive_class) for c in classifications]
    return metrics_from_confusion(confusion(labels, preds))


def evaluate_run(observations, results, cells, detection_ms, positive_class="suspicious"):
    labels = [o["label"] for o in observations]
    obs_level = evaluate(labels, [r["classification"] for r in results], positive_class)
    cell_level = evaluate([c["label"] for c in cells], [c["classification"] for c in cells], positive_class)
    n = len(observations)
    per_obs = [r["exec_us"] for r in results]
    timing = {
        "total_ms": round(detection_ms, 3),
        "mean_us_per_observation": round(sum(per_obs) / n, 2) if n else None,
        "max_us_per_observation": round(max(per_obs), 2) if n else None,
        "observations_per_second": round(n / (detection_ms / 1000), 1) if detection_ms > 0 else None,
    }
    return {"observation_level": obs_level, "cell_level": cell_level, "timing": timing,
            "positive_class": positive_class, "data_source": "SIMULATED"}
