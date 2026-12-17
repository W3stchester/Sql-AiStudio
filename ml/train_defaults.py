"""Regenerate ml/artifacts/model_lab.json using Python ML.

Inspired by https://github.com/W3stchester/SQL-Injection (`ml/train_defaults.py`).
Run: python3 ml/train_defaults.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.model_lab import ALGORITHMS, evaluate, score_queries, train_model  # noqa: E402
from ml.preprocess import deduplicate_rows, fingerprint, read_csv_rows, split_rows  # noqa: E402

TRAIN_DATASET = ROOT_DIR / "data" / "Modified_SQL_Dataset.csv"
ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"


def main() -> None:
    rows = deduplicate_rows(read_csv_rows(TRAIN_DATASET))
    training, remaining = split_rows(rows, 80, "random", 42)
    known = {fingerprint(query) for query, _ in training}
    test = [(query, label) for query, label in remaining if fingerprint(query) not in known]

    artifacts: dict[str, dict] = {}
    for algorithm, (name, description) in ALGORITHMS.items():
        if algorithm == "logistic":
            continue
        bench_model = train_model(algorithm, training)
        metrics = evaluate(test, score_queries(bench_model, [query for query, _ in test]))
        model_id = f"default-{algorithm}"
        artifacts[model_id] = {
            "id": model_id,
            "name": f"Default {name}",
            "description": description,
            "algorithm": algorithm,
            "benchmark": metrics,
            "benchmark_label": "Held-out rows after excluding exact training matches",
            "training_rows": len(training),
            "model": train_model(algorithm, rows),
        }
        print(name, metrics, flush=True)

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = ARTIFACTS_DIR / "model_lab.json"
    out_path.write_text(json.dumps(artifacts, separators=(",", ":")), encoding="utf-8")
    print(f"Saved -> {out_path}")


if __name__ == "__main__":
    main()
