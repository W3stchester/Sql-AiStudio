"""Academic ML evaluation, baseline comparison, threshold tuning, obfuscation
ablation, and token-level explainability suite for SQL-Sniffer.

Produces two lightweight JSON artifacts (no unsafe pickle loading required):
  - ml/artifacts/research_metrics.json
  - ml/artifacts/explain_vocab.json

Run directly:
  python3 ml/research.py
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.model_lab import ALGORITHMS, train_model  # noqa: E402
from ml.normalize import OBFUSCATION_BENCHMARK, normalize_query  # noqa: E402
from ml.preprocess import (  # noqa: E402
    ATTACK_PATTERNS,
    HAS_SKLEARN,
    SQL_TOKEN_PATTERN,
    classify_attack_type,
    deduplicate_rows,
    read_csv_rows,
)

if HAS_SKLEARN:
    import numpy as np  # type: ignore
    import sklearn  # type: ignore
    from sklearn.ensemble import RandomForestClassifier  # type: ignore
    from sklearn.feature_extraction.text import CountVectorizer, HashingVectorizer, TfidfVectorizer  # type: ignore
    from sklearn.linear_model import LogisticRegression  # type: ignore
    from sklearn.metrics import (  # type: ignore
        accuracy_score,
        average_precision_score,
        confusion_matrix,
        precision_recall_curve,
        precision_recall_fscore_support,
        roc_auc_score,
        roc_curve,
    )
    from sklearn.model_selection import StratifiedKFold, train_test_split  # type: ignore
    from sklearn.naive_bayes import ComplementNB  # type: ignore
    from sklearn.svm import LinearSVC  # type: ignore

ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"
RESEARCH_JSON = ARTIFACTS_DIR / "research_metrics.json"
EXPLAIN_JSON = ARTIFACTS_DIR / "explain_vocab.json"
DATASET_PATH = ROOT_DIR / "data" / "Modified_SQL_Dataset.csv"

ATTACK_TYPE_METHOD = "post-detection-rule-tagging"
ATTACK_TYPE_DISCLOSURE = (
    "Primary SQLi detection is performed by binary ML classification. "
    "Attack categories (Union-based, Tautology, Blind, etc.) are assigned after detection "
    "via deterministic regex rules (post-detection rule tagging), not by a multi-class ML classifier."
)

# Rule-based WAF/Regex baseline weights (mirrors traditional ModSecurity/OWASP-style signatures)
BASELINE_RULES: list[tuple[str, re.Pattern[str], float]] = [
    ("Tautology", re.compile(r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I), 0.92),
    ("Quoted Tautology", re.compile(r"['\"]\s*(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+", re.I), 0.90),
    ("Union Select", re.compile(r"\bunion\b(\s+all)?\s+select\b", re.I), 0.95),
    ("Stacked Query", re.compile(r";\s*(drop|insert|update|delete|create|alter|exec)\b", re.I), 0.94),
    ("Time-based Blind", re.compile(r"\b(sleep|pg_sleep|waitfor\s+delay|benchmark)\s*\(", re.I), 0.93),
    ("Error-based", re.compile(r"\b(extractvalue|updatexml|utl_inaddr|convert\s*\(|cast\s*\()", re.I), 0.85),
    ("Command Execution", re.compile(r"\b(xp_cmdshell|exec\s*\(|sp_executesql)\b", re.I), 0.95),
    ("Schema Enum", re.compile(r"\b(information_schema|sys\.|all_tables|table_name|version\s*\()", re.I), 0.86),
    ("Comment Syntax", re.compile(r"(--|#|/\*|\*/)", re.I), 0.62),
    ("SQL Keyword Pair", re.compile(r"\bselect\b[\s\S]{0,80}\bfrom\b", re.I), 0.58),
]


def score_regex_baseline(queries: list[str]) -> list[float]:
    scores: list[float] = []
    for raw in queries:
        q = str(raw)
        best = 0.06
        hits = 0
        for _, pattern, weight in BASELINE_RULES:
            if pattern.search(q):
                hits += 1
                if weight > best:
                    best = weight
        if hits >= 2:
            best = min(0.99, best + 0.04)
        scores.append(round(best, 4))
    return scores


def _downsample_curve(xs: list[float], ys: list[float], ts: list[float], max_points: int = 44) -> list[dict[str, float]]:
    n = len(xs)
    if n == 0:
        return []
    if n <= max_points:
        idxs = list(range(n))
    else:
        step = (n - 1) / (max_points - 1)
        idxs = sorted({0, n - 1, *(round(i * step) for i in range(max_points))})
    out: list[dict[str, float]] = []
    for idx in idxs:
        t = ts[idx] if idx < len(ts) else 1.0
        if not math.isfinite(t):
            t = 1.0 if t > 0 else 0.0
        out.append({"x": round(float(xs[idx]), 4), "y": round(float(ys[idx]), 4), "t": round(float(t), 4)})
    return out


def _binary_metrics_at(y_true: list[int], probs: list[float], threshold: float) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for y, p in zip(y_true, probs):
        pred = 1 if p >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 0:
            tn += 1
        elif y == 0 and pred == 1:
            fp += 1
        else:
            fn += 1
    total = max(1, tp + tn + fp + fn)
    acc = (tp + tn) / total * 100.0
    prec = tp / (tp + fp) * 100.0 if (tp + fp) else 0.0
    rec = tp / (tp + fn) * 100.0 if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) * 100.0 if (fp + tn) else 0.0
    fnr = fn / (fn + tp) * 100.0 if (fn + tp) else 0.0
    return {
        "threshold": round(threshold, 2),
        "accuracy": round(acc, 2),
        "precision": round(prec, 2),
        "recall": round(rec, 2),
        "f1": round(f1, 2),
        "fpr": round(fpr, 2),
        "fnr": round(fnr, 2),
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _threshold_sweep(y_true: list[int], probs: list[float]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    steps = [round(0.30 + 0.05 * i, 2) for i in range(14)]  # 0.30 .. 0.95
    rows = [_binary_metrics_at(y_true, probs, t) for t in steps]
    low_fpr = [r for r in rows if r["fpr"] <= 1.0]
    if low_fpr:
        recommended = max(low_fpr, key=lambda r: (r["recall"], r["f1"]))
    else:
        recommended = max(rows, key=lambda r: r["f1"])
    return rows, recommended


def _evaluate_model_full(
    model_id: str,
    name: str,
    kind: str,
    y_true: list[int],
    probs: list[float],
    latency_ms: float,
    model_size_kb: float,
    cv_5fold: dict[str, float] | None = None,
) -> dict[str, Any]:
    at_default = _binary_metrics_at(y_true, probs, 0.5)
    sweep, recommended = _threshold_sweep(y_true, probs)

    if HAS_SKLEARN:
        y_arr = np.asarray(y_true, dtype=np.int32)
        p_arr = np.asarray(probs, dtype=np.float64)
        roc_auc = float(roc_auc_score(y_arr, p_arr))
        pr_auc = float(average_precision_score(y_arr, p_arr))
        fpr_arr, tpr_arr, roc_t = roc_curve(y_arr, p_arr)
        prec_arr, rec_arr, pr_t = precision_recall_curve(y_arr, p_arr)
        roc_points = _downsample_curve(fpr_arr.tolist(), tpr_arr.tolist(), roc_t.tolist())
        pr_points = _downsample_curve(rec_arr.tolist(), prec_arr.tolist(), list(pr_t) + [1.0])
    else:
        roc_auc = 0.0
        pr_auc = 0.0
        roc_points = []
        pr_points = []

    return {
        "id": model_id,
        "name": name,
        "kind": kind,
        "accuracy": at_default["accuracy"],
        "precision": at_default["precision"],
        "recall": at_default["recall"],
        "f1": at_default["f1"],
        "fpr": at_default["fpr"],
        "fnr": at_default["fnr"],
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "confusion": at_default["confusion"],
        "latency_ms": round(latency_ms, 4),
        "model_size_kb": round(model_size_kb, 1),
        "cv_5fold": cv_5fold,
        "roc_curve": [{"fpr": p["x"], "tpr": p["y"], "threshold": p["t"]} for p in roc_points],
        "pr_curve": [{"recall": p["x"], "precision": p["y"], "threshold": p["t"]} for p in pr_points],
        "thresholds": sweep,
        "recommended_threshold": recommended,
    }


def _train_and_save_explain_model(X_train_text: list[str], y_train: list[int], out_path: Path) -> None:
    """Train a compact, human-readable word+char LogisticRegression model for XAI."""
    vec = TfidfVectorizer(
        lowercase=True,
        token_pattern=SQL_TOKEN_PATTERN,
        ngram_range=(1, 2),
        min_df=2,
        max_features=8000,
        sublinear_tf=True,
    )
    X_mat = vec.fit_transform(X_train_text)
    clf = LogisticRegression(C=4.0, solver="liblinear", class_weight="balanced", max_iter=500, random_state=42)
    clf.fit(X_mat, y_train)
    vocab = vec.get_feature_names_out()
    coefs = clf.coef_[0]
    idf = vec.idf_
    # Keep top informative positive/negative weights to keep JSON compact and fast
    order = np.argsort(np.abs(coefs))[::-1][:4500]
    weights: dict[str, list[float]] = {}
    for idx in order:
        token = str(vocab[idx])
        weights[token] = [round(float(coefs[idx]), 4), round(float(idf[idx]), 4)]
    payload = {
        "version": 1,
        "method": "tfidf-logistic-coef",
        "token_pattern": SQL_TOKEN_PATTERN,
        "ngram_range": [1, 2],
        "intercept": round(float(clf.intercept_[0]), 4),
        "weights": weights,
    }
    out_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")


def _extract_tokens(text: str, token_pattern: str = SQL_TOKEN_PATTERN) -> list[str]:
    base_tokens = re.findall(token_pattern, text.lower())
    out = list(base_tokens)
    for i in range(len(base_tokens) - 1):
        out.append(f"{base_tokens[i]} {base_tokens[i + 1]}")
    return out


@lru_cache(maxsize=2)
def _load_explain_artifact(path_str: str) -> dict[str, Any] | None:
    p = Path(path_str)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def explain_query(query: str, top_k: int = 8, artifact_path: Path = EXPLAIN_JSON) -> dict[str, Any]:
    norm_info = normalize_query(query)
    raw = norm_info["raw"]
    attack_type = classify_attack_type(raw)
    artifact = _load_explain_artifact(str(artifact_path.resolve()))

    if artifact and isinstance(artifact.get("weights"), dict):
        weights: dict[str, list[float]] = artifact["weights"]
        tokens = _extract_tokens(raw, artifact.get("token_pattern", SQL_TOKEN_PATTERN))
        counts = Counter(tokens)
        # Compute sublinear TF-IDF weights matching the fitted explainer
        tf_idf: dict[str, float] = {}
        sq_sum = 0.0
        for tok, cnt in counts.items():
            entry = weights.get(tok)
            if not entry:
                continue
            tf = 1.0 + math.log(cnt)
            val = tf * float(entry[1])
            tf_idf[tok] = val
            sq_sum += val * val
        norm = math.sqrt(sq_sum) or 1.0
        contributions: list[dict[str, Any]] = []
        for tok, val in tf_idf.items():
            coef = float(weights[tok][0])
            contrib = coef * (val / norm)
            if abs(contrib) < 0.01:
                continue
            contributions.append(
                {
                    "token": tok,
                    "weight": round(contrib, 4),
                    "direction": "suspicious" if contrib > 0 else "benign",
                }
            )
        contributions.sort(key=lambda item: abs(item["weight"]), reverse=True)
        # Include structural normalization indicators as context when applicable
        if contributions:
            return {
                "method": "linear-tfidf-ngram",
                "note": "Exact token & 2-gram contributions (coef × tf-idf) from the interpretable linear explainer.",
                "attack_type_method": ATTACK_TYPE_METHOD,
                "normalized_query": norm_info["normalized"],
                "normalization_changed": norm_info["changed"],
                "obfuscation_flags": [k for k, v in norm_info["flags"].items() if v],
                "matched_rules": [label for label, pat, _ in BASELINE_RULES if pat.search(raw)],
                "contributions": contributions[:top_k],
            }

    # Graceful structural indicator fallback (e.g. unknown vocabulary or tree model)
    matched_rules = [
        {"token": label, "weight": round(w, 2), "direction": "suspicious"}
        for label, pat, w in BASELINE_RULES
        if pat.search(raw) or pat.search(norm_info["normalized"])
    ]
    return {
        "method": "indicator-fallback",
        "note": "No overlapping linear n-grams found; showing structural SQL pattern indicators.",
        "attack_type_method": ATTACK_TYPE_METHOD,
        "normalized_query": norm_info["normalized"],
        "normalization_changed": norm_info["changed"],
        "obfuscation_flags": [k for k, v in norm_info["flags"].items() if v],
        "matched_rules": [m["token"] for m in matched_rules],
        "contributions": matched_rules[:top_k],
        "fallback_attack_type": attack_type,
    }


def _compute_cv_5fold(estimator_factory, X_all, y_all: np.ndarray, is_margin: bool = False) -> dict[str, float]:
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    accs: list[float] = []
    f1s: list[float] = []
    aucs: list[float] = []
    for train_idx, val_idx in skf.split(X_all, y_all):
        est = estimator_factory()
        est.fit(X_all[train_idx], y_all[train_idx])
        if is_margin:
            raw = est.decision_function(X_all[val_idx])
            probs = 1.0 / (1.0 + np.exp(-np.clip(raw, -60.0, 60.0)))
        else:
            probs = est.predict_proba(X_all[val_idx])[:, 1]
        preds = (probs >= 0.5).astype(int)
        yv = y_all[val_idx]
        accs.append(float(accuracy_score(yv, preds)) * 100.0)
        _, _, f1, _ = precision_recall_fscore_support(yv, preds, average="binary", zero_division=0)
        f1s.append(float(f1) * 100.0)
        aucs.append(float(roc_auc_score(yv, probs)))
    return {
        "mean_accuracy": round(float(np.mean(accs)), 2),
        "std_accuracy": round(float(np.std(accs)), 2),
        "mean_f1": round(float(np.mean(f1s)), 2),
        "std_f1": round(float(np.std(f1s)), 2),
        "mean_roc_auc": round(float(np.mean(aucs)), 4),
        "std_roc_auc": round(float(np.std(aucs)), 4),
    }


def _measure_size_kb(obj: Any) -> float:
    return len(json.dumps(obj, separators=(",", ":")).encode("utf-8")) / 1024.0


def run_research_benchmark(dataset_path: Path = DATASET_PATH, out_path: Path = RESEARCH_JSON) -> dict[str, Any]:
    if not HAS_SKLEARN:
        raise RuntimeError("scikit-learn is required to run the full research benchmark.")
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    raw_rows = read_csv_rows(dataset_path)
    unique_rows = deduplicate_rows(raw_rows)
    queries = [r[0] for r in unique_rows]
    labels = [r[1] for r in unique_rows]

    X_train_text, X_test_text, y_train, y_test = train_test_split(
        queries,
        labels,
        test_size=0.20,
        random_state=42,
        stratify=labels,
    )

    hashing = HashingVectorizer(
        analyzer="char",
        ngram_range=(2, 4),
        n_features=4096,
        alternate_sign=False,
        norm="l2",
    )
    X_train = hashing.transform(X_train_text)
    X_test = hashing.transform(X_test_text)
    X_all = hashing.transform(queries)
    y_train_arr = np.asarray(y_train, dtype=np.int32)
    y_all_arr = np.asarray(labels, dtype=np.int32)

    results: list[dict[str, Any]] = []

    # 1. Regex / WAF rule-based baseline
    t0 = time.perf_counter()
    baseline_probs = score_regex_baseline(X_test_text)
    baseline_ms = (time.perf_counter() - t0) * 1000.0 / max(1, len(X_test_text))
    results.append(
        _evaluate_model_full(
            model_id="regex-baseline",
            name="Regex / WAF Baseline",
            kind="rule-based",
            y_true=y_test,
            probs=baseline_probs,
            latency_ms=baseline_ms,
            model_size_kb=_measure_size_kb([pat.pattern for _, pat, _ in BASELINE_RULES]),
            cv_5fold=None,
        )
    )

    # 2. Four ML models evaluated on the exact same split + 5-fold CV
    specs = [
        (
            "logistic",
            ALGORITHMS["logistic"][0],
            "ml",
            lambda: LogisticRegression(max_iter=350, solver="liblinear", class_weight="balanced", random_state=42),
            False,
        ),
        (
            "svm",
            ALGORITHMS["svm"][0],
            "ml",
            lambda: LinearSVC(class_weight="balanced", random_state=42),
            True,
        ),
        (
            "bayes",
            ALGORITHMS["bayes"][0],
            "ml",
            lambda: ComplementNB(),
            False,
        ),
        (
            "forest",
            ALGORITHMS["forest"][0],
            "ml",
            lambda: RandomForestClassifier(
                n_estimators=24,
                max_depth=10,
                max_features=64,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
                n_jobs=1,
            ),
            False,
        ),
    ]

    trained_lr_raw = None
    for model_id, name, kind, factory, is_margin in specs:
        est = factory()
        est.fit(X_train, y_train_arr)
        if model_id == "logistic":
            trained_lr_raw = est

        # Time inference end-to-end (vectorize + predict) on test split
        t0 = time.perf_counter()
        X_timed = hashing.transform(X_test_text)
        if is_margin:
            raw_scores = est.decision_function(X_timed)
            probs = (1.0 / (1.0 + np.exp(-np.clip(raw_scores, -60.0, 60.0)))).tolist()
        else:
            probs = est.predict_proba(X_timed)[:, 1].tolist()
        latency_ms = (time.perf_counter() - t0) * 1000.0 / max(1, len(X_test_text))

        # Estimate portable JSON size matching runtime artifacts
        if model_id == "forest":
            tree_nodes = sum(int(m.tree_.node_count) for m in est.estimators_)
            size_kb = (tree_nodes * 28.0) / 1024.0
        else:
            # 4096 float coefficients serialized cleanly
            size_kb = 4096 * 10.0 / 1024.0

        cv = _compute_cv_5fold(factory, X_all, y_all_arr, is_margin=is_margin)
        results.append(
            _evaluate_model_full(
                model_id=model_id,
                name=name,
                kind=kind,
                y_true=y_test,
                probs=probs,
                latency_ms=latency_ms,
                model_size_kb=size_kb,
                cv_5fold=cv,
            )
        )

    # 3. Train & save compact interpretable linear XAI artifact
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    _train_and_save_explain_model(X_train_text, y_train, EXPLAIN_JSON)

    # 4. Obfuscation robustness & normalization ablation study
    assert trained_lr_raw is not None
    norm_train_text = [normalize_query(q)["normalized"] for q in X_train_text]
    norm_test_text = [normalize_query(q)["normalized"] for q in X_test_text]
    X_train_norm = hashing.transform(norm_train_text)
    X_test_norm = hashing.transform(norm_test_text)

    trained_lr_norm = LogisticRegression(max_iter=350, solver="liblinear", class_weight="balanced", random_state=42)
    trained_lr_norm.fit(X_train_norm, y_train_arr)

    clean_raw_probs = trained_lr_raw.predict_proba(X_test)[:, 1].tolist()
    clean_norm_probs = trained_lr_norm.predict_proba(X_test_norm)[:, 1].tolist()
    clean_raw_metrics = _binary_metrics_at(y_test, clean_raw_probs, 0.5)
    clean_norm_metrics = _binary_metrics_at(y_test, clean_norm_probs, 0.5)

    obf_queries = [item["query"] for item in OBFUSCATION_BENCHMARK]
    obf_labels = [int(item["label"]) for item in OBFUSCATION_BENCHMARK]
    obf_norm_queries = [normalize_query(q)["normalized"] for q in obf_queries]

    obf_regex_raw = score_regex_baseline(obf_queries)
    obf_regex_norm = score_regex_baseline(obf_norm_queries)
    obf_ml_raw = trained_lr_raw.predict_proba(hashing.transform(obf_queries))[:, 1].tolist()
    obf_ml_norm = trained_lr_norm.predict_proba(hashing.transform(obf_norm_queries))[:, 1].tolist()

    # Category-level recall/accuracy breakdown
    categories: list[str] = []
    for item in OBFUSCATION_BENCHMARK:
        if item["category"] not in categories:
            categories.append(item["category"])

    by_category: list[dict[str, Any]] = []
    for cat in categories:
        idxs = [i for i, item in enumerate(OBFUSCATION_BENCHMARK) if item["category"] == cat]
        total = len(idxs)
        is_benign = OBFUSCATION_BENCHMARK[idxs[0]]["label"] == 0
        def _rate(scores: list[float]) -> float:
            if is_benign:
                return round(sum(1 for i in idxs if scores[i] < 0.5) / total * 100.0, 1)
            return round(sum(1 for i in idxs if scores[i] >= 0.5) / total * 100.0, 1)
        by_category.append(
            {
                "category": cat,
                "label": 0 if is_benign else 1,
                "samples": total,
                "regex_raw": _rate(obf_regex_raw),
                "regex_normalized": _rate(obf_regex_norm),
                "ml_raw": _rate(obf_ml_raw),
                "ml_normalized": _rate(obf_ml_norm),
            }
        )

    sample_cases = []
    for i in [0, 6, 12, 18, 24]:
        item = OBFUSCATION_BENCHMARK[i]
        sample_cases.append(
            {
                "query": item["query"],
                "normalized": obf_norm_queries[i],
                "label": item["label"],
                "category": item["category"],
                "regex_raw": round(obf_regex_raw[i], 3),
                "ml_raw": round(obf_ml_raw[i], 3),
                "ml_normalized": round(obf_ml_norm[i], 3),
            }
        )

    # 5. Post-detection rule-based attack_type breakdown on true SQLi in test set
    type_counts = Counter(classify_attack_type(q) for q, y in zip(X_test_text, y_test) if y == 1)
    attack_type_distribution = [{"type": k, "count": int(v)} for k, v in type_counts.most_common()]

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "backend": "scikit-learn",
        "sklearn_version": sklearn.__version__,
        "python_version": sys.version.split()[0],
        "dataset": {
            "file": dataset_path.name,
            "raw_rows": len(raw_rows),
            "unique_rows": len(unique_rows),
            "duplicates_removed": len(raw_rows) - len(unique_rows),
            "train_rows": len(X_train_text),
            "test_rows": len(X_test_text),
            "split": "Stratified 80/20 (random_state=42)",
        },
        "models": results,
        "obfuscation": {
            "suite_size": len(OBFUSCATION_BENCHMARK),
            "attack_samples": sum(1 for y in obf_labels if y == 1),
            "benign_samples": sum(1 for y in obf_labels if y == 0),
            "clean_test_raw": clean_raw_metrics,
            "clean_test_normalized": clean_norm_metrics,
            "suite_regex_raw": _binary_metrics_at(obf_labels, obf_regex_raw, 0.5),
            "suite_regex_normalized": _binary_metrics_at(obf_labels, obf_regex_norm, 0.5),
            "suite_ml_raw": _binary_metrics_at(obf_labels, obf_ml_raw, 0.5),
            "suite_ml_normalized": _binary_metrics_at(obf_labels, obf_ml_norm, 0.5),
            "by_category": by_category,
            "samples": sample_cases,
        },
        "attack_type_disclosure": {
            "method": ATTACK_TYPE_METHOD,
            "summary": ATTACK_TYPE_DISCLOSURE,
            "distribution": attack_type_distribution,
            "rule_count": len(ATTACK_PATTERNS),
        },
        "prevention_note": (
            "ML detection and IP/WAF blocking act as defense-in-depth (IDS/IPS). "
            "True root-cause SQL injection prevention in application code requires parameterized queries / prepared statements."
        ),
    }

    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "explain":
        print(json.dumps(explain_query(sys.argv[2]), indent=2))
    else:
        data = run_research_benchmark()
        print(
            f"Generated {RESEARCH_JSON} with scikit-learn {data['sklearn_version']} "
            f"({data['dataset']['unique_rows']} unique rows, {len(data['models'])} models)."
        )
