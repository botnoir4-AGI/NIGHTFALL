"""Regression and false-positive evaluation from labeled corpus cases."""
from __future__ import annotations

from pathlib import Path

from .campaign import load_campaign, run_campaign


def evaluate_campaign(path: str | Path) -> dict:
    campaign = load_campaign(path)
    result = run_campaign(campaign)
    tp = fp = tn = fn = 0
    for case, observed in zip(campaign["cases"], result["results"]):
        expected = set(case.get("expected_rules", []))
        actual = set(observed["actual_rules"])
        labels = case.get("labels", {})
        # Rule-level labels allow explicit benign lookalikes / known expected detections.
        universe = set(labels) | expected | actual
        for rule in universe:
            truth = labels.get(rule, rule in expected)
            detected = rule in actual
            if truth and detected: tp += 1
            elif not truth and detected: fp += 1
            elif not truth and not detected: tn += 1
            else: fn += 1
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "campaign_id": result["campaign_id"], "cases": result["case_count"],
        "case_pass_rate": result["passed"] / result["case_count"],
        "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4), "f1": round(f1, 4),
        "limitations": "Metrics are only as reliable as corpus labels and rule coverage."
    }
