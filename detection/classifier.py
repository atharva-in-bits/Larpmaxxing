"""Module 5 - Threat classification (Normal / Suspicious / High Risk)."""

NORMAL, SUSPICIOUS, HIGH_RISK = "Normal", "Suspicious", "High Risk"
LEVELS = [NORMAL, SUSPICIOUS, HIGH_RISK]


def classify(score, n_categories, thresholds):
    """Map an anomaly score to a threat class.

    High Risk requires BOTH a high score and corroboration from several
    independent indicator categories; otherwise a high score is capped at
    Suspicious. This enforces "no single indicator is definitive proof".
    """
    if score >= thresholds["high_risk"] and n_categories >= thresholds["min_categories_high_risk"]:
        return HIGH_RISK
    if score >= thresholds["suspicious"]:
        return SUSPICIOUS
    return NORMAL


def is_positive(classification, positive_class="suspicious"):
    """Whether a classification counts as 'alert raised' for evaluation."""
    if positive_class == "high_risk":
        return classification == HIGH_RISK
    return classification in (SUSPICIOUS, HIGH_RISK)


def validate_thresholds(t):
    errors = []
    if not (0 < t["suspicious"] < t["high_risk"] <= 100):
        errors.append("Require 0 < suspicious < high_risk <= 100")
    if not (1 <= t["min_categories_high_risk"] <= 10):
        errors.append("min_categories_high_risk must be between 1 and 10")
    if not (1 <= t["min_ue_corroboration"] <= 20):
        errors.append("min_ue_corroboration must be between 1 and 20")
    return errors
