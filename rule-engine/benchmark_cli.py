import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import auditor_bootstrap  # noqa: E402,F401
from benchmark import evaluate_ground_truth
from run_audit import run_full_audit

SAMPLE_EXPECTATIONS: dict[str, set[str]] = {
    "vulnerable_agent": {"AGT-TAINT-001", "AGT-TAINT-002", "AGT-PROMPT-004", "MCP-SEC-001", "MCP-SEC-002", "MCP-SEC-003"},
    "hardened_agent": set(),
    "crewai_autogen_vuln": {"AGT-PROMPT-004", "AGT-TAINT-001"},
    "crewai_autogen_safe": set(),
}


def run_benchmark_suite(samples_root: Path) -> dict:
    per_sample: dict[str, dict] = {}
    all_tp = 0
    all_fp = 0
    all_fn = 0

    for sample_name, expected_rules in SAMPLE_EXPECTATIONS.items():
        sample_dir = samples_root / sample_name
        if not sample_dir.exists():
            continue
        _, _, findings = run_full_audit(sample_dir, fail_on="high", include_dynamic=False)
        predicted_rules = {f.rule_id for f in findings}
        metrics = evaluate_ground_truth(predicted_rules, expected_rules)
        per_sample[sample_name] = metrics
        all_tp += metrics["true_positives"]
        all_fp += metrics["false_positives"]
        all_fn += metrics["false_negatives"]

    micro_precision = round(all_tp / (all_tp + all_fp), 4) if (all_tp + all_fp) > 0 else 1.0
    micro_recall = round(all_tp / (all_tp + all_fn), 4) if (all_tp + all_fn) > 0 else 1.0
    micro_f1 = (
        round((2 * micro_precision * micro_recall) / (micro_precision + micro_recall), 4)
        if (micro_precision + micro_recall) > 0
        else 0.0
    )

    return {
        "micro_precision": micro_precision,
        "micro_recall": micro_recall,
        "micro_f1": micro_f1,
        "total_true_positives": all_tp,
        "total_false_positives": all_fp,
        "total_false_negatives": all_fn,
        "samples": per_sample,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ground-truth benchmark across sample fixtures")
    parser.add_argument("--samples-dir", default="samples", help="Directory containing sample fixtures")
    parser.add_argument("--out", default="outputs/benchmark_metrics.json", help="Output JSON path")
    args = parser.parse_args()

    summary = run_benchmark_suite(Path(args.samples_dir))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Benchmark complete | micro_precision={summary['micro_precision']} | "
        f"micro_recall={summary['micro_recall']} | micro_f1={summary['micro_f1']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
