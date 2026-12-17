"""Train and evaluate the baseline SQL-Sniffer Logistic Regression detector in Python.

Inspired by https://github.com/W3stchester/SQL-Injection (`ml/train_model.py`).
When scikit-learn + joblib + pandas are installed (`pip install -r ml/requirements.txt`),
builds the full FeatureUnion (SQL-aware word 1-2 grams + char_wb 3-5 grams +
VarianceThreshold) + LogisticRegression pipeline (`ML_model.pkl`, `vectorizer.joblib`).
Without scikit-learn, evaluates the pure-Python HashingVectorizer logistic model and
reports held-out benchmark metrics.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.model_lab import evaluate, score_queries, train_model  # noqa: E402
from ml.preprocess import HAS_SKLEARN, build_vectorizer, load_dataset, read_csv_rows, split_rows  # noqa: E402

TRAIN_DATASET = ROOT_DIR / "data" / "Modified_SQL_Dataset.csv"
ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"
METRICS_PATH = ARTIFACTS_DIR / "metrics.json"
MODEL_PATH = ARTIFACTS_DIR / "ML_model.pkl"
VECTORIZER_PATH = ARTIFACTS_DIR / "vectorizer.joblib"


def main() -> None:
    t0 = time.time()
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    if HAS_SKLEARN:
        import joblib  # type: ignore
        import sklearn  # type: ignore
        from sklearn.linear_model import LogisticRegression  # type: ignore
        from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score  # type: ignore
        from sklearn.model_selection import train_test_split  # type: ignore

        train_df = load_dataset(TRAIN_DATASET)
        vectorizer = build_vectorizer()
        X_all = vectorizer.fit_transform(train_df["Query"])
        y_all = train_df["Label"].to_numpy()

        clf_kwargs = dict(C=4.0, solver="liblinear", max_iter=1000, class_weight="balanced")
        X_tr, X_te, y_tr, y_te = train_test_split(X_all, y_all, test_size=0.2, random_state=42, stratify=y_all)
        clf_split = LogisticRegression(**clf_kwargs).fit(X_tr, y_tr)
        y_pred = clf_split.predict(X_te)
        tn, fp, fn, tp = confusion_matrix(y_te, y_pred, labels=[0, 1]).ravel()
        exp1 = {
            "accuracy": round(float(accuracy_score(y_te, y_pred)) * 100, 2),
            "precision": round(float(precision_score(y_te, y_pred, zero_division=0)) * 100, 2),
            "recall": round(float(recall_score(y_te, y_pred, zero_division=0)) * 100, 2),
            "f1": round(float(f1_score(y_te, y_pred, zero_division=0)) * 100, 2),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "samples": int(len(y_te)),
            "train_size": int(X_tr.shape[0]),
            "test_size": int(X_te.shape[0]),
        }

        model = LogisticRegression(**clf_kwargs).fit(X_all, y_all)
        joblib.dump(model, MODEL_PATH)
        joblib.dump(vectorizer, VECTORIZER_PATH)
        metrics = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sklearn_version": sklearn.__version__,
            "model": "LogisticRegression",
            "model_params": clf_kwargs,
            "features": {
                "n_features": int(X_all.shape[1]),
                "vectorizer": "FeatureUnion(word 1-2 gram + char_wb 3-5 gram) -> VarianceThreshold",
            },
            "experiment_1": exp1,
            "headline": {k: exp1[k] for k in ("accuracy", "precision", "recall", "f1")},
        }
        METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(f"Saved scikit-learn artifacts to {ARTIFACTS_DIR} in {time.time() - t0:.1f}s")
        return

    rows = read_csv_rows(TRAIN_DATASET)
    train_rows, test_rows = split_rows(rows, 80, "random", 42)
    model = train_model("logistic", train_rows)
    probs = score_queries(model, [q for q, _ in test_rows])
    metrics = evaluate(test_rows, probs)
    print(f"Pure-Python Logistic Regression (80/20 split) completed in {time.time() - t0:.1f}s:")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
