from evaluation.metrics import confusion, evaluate, metrics_from_confusion


def test_confusion_and_metrics():
    labels = [1, 1, 1, 0, 0, 0, 0, 1]
    preds = [1, 1, 0, 0, 1, 0, 0, 1]
    c = confusion(labels, preds)
    assert c == {"tp": 3, "fp": 1, "tn": 3, "fn": 1}
    m = metrics_from_confusion(c)
    assert m["detection_rate"] == m["recall"] == 0.75
    assert m["false_positive_rate"] == 0.25
    assert m["accuracy"] == 0.75
    assert m["precision"] == 0.75
    assert m["f1"] == 0.75


def test_undefined_metrics_are_none_not_zero():
    m = metrics_from_confusion({"tp": 0, "fp": 0, "tn": 10, "fn": 0})
    assert m["detection_rate"] is None and m["precision"] is None
    assert m["false_positive_rate"] == 0.0 and m["accuracy"] == 1.0


def test_evaluate_positive_class():
    labels = [1, 1, 0]
    cls = ["High Risk", "Suspicious", "Suspicious"]
    assert evaluate(labels, cls, "suspicious")["tp"] == 2
    m = evaluate(labels, cls, "high_risk")
    assert m["tp"] == 1 and m["fn"] == 1 and m["fp"] == 0
