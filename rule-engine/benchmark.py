import auditor_bootstrap  # noqa: F401
from models import Finding


def evaluate_ground_truth(
    predicted_rule_ids: set[str],
    expected_rule_ids: set[str],
) -> dict:
    tp = len(predicted_rule_ids & expected_rule_ids)
    fp = len(predicted_rule_ids - expected_rule_ids)
    fn = len(expected_rule_ids - predicted_rule_ids)

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "matched_rules": sorted(predicted_rule_ids & expected_rule_ids),
        "missed_rules": sorted(expected_rule_ids - predicted_rule_ids),
        "unexpected_rules": sorted(predicted_rule_ids - expected_rule_ids),
    }


def tag_findings_with_ground_truth(findings: list[Finding], expected_rule_ids: set[str]) -> list[Finding]:
    tagged: list[Finding] = []
    for f in findings:
        tagged.append(f.model_copy(update={"ground_truth": f.rule_id in expected_rule_ids}))
    return tagged
