"""Python ML training, scoring, and evaluation engine for SQL-Sniffer.

Inspired by https://github.com/W3stchester/SQL-Injection (`backend/model_lab.py`
and `backend/detection.py`).

Uses `scikit-learn` (`LogisticRegression`, `LinearSVC`, `RandomForestClassifier`,
`ComplementNB`, `HashingVectorizer`) when installed, and seamlessly uses an exact
pure-Python 3.11+ implementation when `scikit-learn` is unavailable so Python ML
always runs without missing-dependency crashes.
"""

from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from ml.preprocess import (
    FEATURES,
    HAS_SKLEARN,
    build_hashing_vectorizer,
    classify_attack_type,
    mulberry32,
    vectorize_query,
)

if HAS_SKLEARN:
    import joblib  # type: ignore
    import numpy as np  # type: ignore
    from sklearn.ensemble import RandomForestClassifier  # type: ignore
    from sklearn.linear_model import LogisticRegression  # type: ignore
    from sklearn.metrics import (  # type: ignore
        accuracy_score,
        confusion_matrix,
        precision_recall_fscore_support,
    )
    from sklearn.naive_bayes import ComplementNB  # type: ignore
    from sklearn.svm import LinearSVC  # type: ignore

DEFAULT_MODEL_ID = "default-logistic"
THRESHOLD = 0.5

ALGORITHMS: dict[str, tuple[str, str]] = {
    "logistic": ("Logistic Regression", "Linear classifier with a probability output."),
    "svm": (
        "Linear SVM",
        "Margin classifier. The displayed score maps the margin to 0–100%; it is not a calibrated probability.",
    ),
    "forest": ("Random Forest", "24 bounded trees. Risk is the mean positive class probability from the trees."),
    "bayes": (
        "Complement Naive Bayes",
        "Classifies character patterns with a model designed for imbalanced text data.",
    ),
}

_HASHING_VEC = build_hashing_vectorizer()


def _valid_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and -100000 <= value <= 100000


def validate_model(model: Any) -> dict[str, Any]:
    if not isinstance(model, dict) or model.get("version") != 1 or not isinstance(model.get("kind"), str) or model["kind"] not in ALGORITHMS:
        raise ValueError("Invalid trained model.")

    if model["kind"] == "forest":
        trees = model.get("trees")
        if not isinstance(trees, list) or not (1 <= len(trees) <= 24):
            raise ValueError("Invalid forest.")
        clean_trees: list[list[list[float | int]]] = []
        for tree in trees:
            if not isinstance(tree, list) or not (1 <= len(tree) <= 2047):
                raise ValueError("Invalid forest tree.")
            depths = [0] * len(tree)
            clean_nodes: list[list[float | int]] = []
            for index, node in enumerate(tree):
                is_leaf = isinstance(node, list) and len(node) == 1 and _valid_number(node[0]) and 0 <= node[0] <= 1
                is_branch = (
                    isinstance(node, list)
                    and len(node) == 4
                    and type(node[0]) is int
                    and 0 <= node[0] < FEATURES
                    and _valid_number(node[1])
                    and type(node[2]) is int
                    and type(node[3]) is int
                    and index < node[2] < len(tree)
                    and index < node[3] < len(tree)
                )
                if not (is_leaf or is_branch) or depths[index] > 10:
                    raise ValueError("Invalid forest node.")
                if is_branch:
                    depths[node[2]] = max(depths[node[2]], depths[index] + 1)
                    depths[node[3]] = max(depths[node[3]], depths[index] + 1)
                    clean_nodes.append([node[0], float(node[1]), node[2], node[3]])
                else:
                    clean_nodes.append([float(node[0])])
            clean_trees.append(clean_nodes)
        return {"kind": "forest", "version": 1, "trees": clean_trees}

    coef = model.get("coef")
    bias = model.get("bias")
    if not isinstance(coef, list) or len(coef) != FEATURES or not all(_valid_number(v) for v in coef) or not _valid_number(bias):
        raise ValueError("Invalid linear coefficients.")
    return {
        "kind": model["kind"],
        "version": 1,
        "coef": [float(v) for v in coef],
        "bias": float(bias),
    }


def _train_linear_python(
    kind: str,
    vectors: list[dict[int, float]],
    labels: list[int],
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    coef = [0.0] * FEATURES
    bias = 0.0
    n = len(vectors)
    pos_count = sum(1 for y in labels if y == 1)
    neg_count = n - pos_count
    w_pos = n / (2.0 * pos_count)
    w_neg = n / (2.0 * neg_count)

    epochs = min(25, max(8, 40000 // max(1, n)))
    lam = 0.0005 if kind == "logistic" else 0.0008
    rand = mulberry32(42)
    order = list(range(n))

    for epoch in range(epochs):
        for i in range(n - 1, 0, -1):
            j = int(rand() * (i + 1))
            order[i], order[j] = order[j], order[i]

        lr = 0.6 / (1.0 + 0.15 * epoch)
        for idx in order:
            vec = vectors[idx]
            y = labels[idx]
            sample_weight = w_pos if y == 1 else w_neg
            margin = bias
            for f, v in vec.items():
                margin += coef[f] * v

            if kind == "logistic":
                clipped = max(-30.0, min(30.0, margin))
                prob = 1.0 / (1.0 + math.exp(-clipped))
                err = (y - prob) * sample_weight
                bias += lr * err * 0.25
                for f, v in vec.items():
                    coef[f] += lr * (err * v - lam * coef[f])
            else:
                signed_y = 1.0 if y == 1 else -1.0
                if signed_y * margin < 1.0:
                    step = lr * signed_y * sample_weight
                    bias += step * 0.25
                    for f, v in vec.items():
                        coef[f] += step * v - lr * lam * coef[f]
                else:
                    decay = 1.0 - lr * lam
                    for f in vec:
                        coef[f] *= decay

        if progress_cb:
            progress_cb(epoch + 1, epochs, f"Completed training epoch {epoch + 1} of {epochs}")

    return {
        "kind": kind,
        "version": 1,
        "coef": [round(v, 8) for v in coef],
        "bias": round(bias, 8),
    }


def _train_bayes_python(
    vectors: list[dict[int, float]],
    labels: list[int],
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    sum_pos = [1.0] * FEATURES
    sum_neg = [1.0] * FEATURES
    total_pos = float(FEATURES)
    total_neg = float(FEATURES)
    total = len(vectors)

    for i, vec in enumerate(vectors):
        is_pos = labels[i] == 1
        target = sum_pos if is_pos else sum_neg
        added = 0.0
        for f, v in vec.items():
            target[f] += v
            added += v
        if is_pos:
            total_pos += added
        else:
            total_neg += added
        if progress_cb and ((i + 1) % 2000 == 0 or i + 1 == total):
            progress_cb(i + 1, total, f"Scored {i + 1:,} / {total:,} rows")

    log_total_pos = math.log(total_pos)
    log_total_neg = math.log(total_neg)
    coef = [round((math.log(sum_pos[f]) - log_total_pos) - (math.log(sum_neg[f]) - log_total_neg), 8) for f in range(FEATURES)]
    return {"kind": "bayes", "version": 1, "coef": coef, "bias": 0.0}


def _train_forest_python(
    vectors: list[dict[int, float]],
    labels: list[int],
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    rand = mulberry32(42)
    n = len(vectors)
    num_trees = 24
    max_depth = 6
    max_features = 48
    trees: list[list[list[float | int]]] = []

    def build_node(indices: list[int], depth: int, nodes: list[list[float | int]]) -> int:
        pos = sum(1 for idx in indices if labels[idx] == 1)
        tot = len(indices)
        prob = pos / tot if tot > 0 else 0.5

        if depth >= max_depth or tot < 4 or pos == 0 or pos == tot:
            leaf_idx = len(nodes)
            nodes.append([round(prob, 6)])
            return leaf_idx

        active_features: set[int] = set()
        sample_size = min(tot, 32)
        for _ in range(sample_size):
            vec = vectors[indices[int(rand() * tot)]]
            active_features.update(vec.keys())

        candidates = list(active_features)
        for i in range(len(candidates) - 1, 0, -1):
            j = int(rand() * (i + 1))
            candidates[i], candidates[j] = candidates[j], candidates[i]
        tried = candidates[:max_features]

        best_feature = -1
        best_threshold = 0.0
        best_gini = float("inf")
        thresh = 0.0001

        for f in tried:
            left_pos = 0
            left_tot = 0
            right_pos = 0
            right_tot = 0
            for idx in indices:
                if vectors[idx].get(f, 0.0) <= thresh:
                    left_tot += 1
                    if labels[idx] == 1:
                        left_pos += 1
                else:
                    right_tot += 1
                    if labels[idx] == 1:
                        right_pos += 1
            if left_tot < 2 or right_tot < 2:
                continue
            p_l = left_pos / left_tot
            p_r = right_pos / right_tot
            gini = (left_tot * (1.0 - p_l * p_l - (1.0 - p_l) * (1.0 - p_l)) + right_tot * (1.0 - p_r * p_r - (1.0 - p_r) * (1.0 - p_r))) / tot
            if gini < best_gini:
                best_gini = gini
                best_feature = f
                best_threshold = thresh

        if best_feature == -1:
            leaf_idx = len(nodes)
            nodes.append([round(prob, 6)])
            return leaf_idx

        best_left: list[int] = []
        best_right: list[int] = []
        for idx in indices:
            if vectors[idx].get(best_feature, 0.0) <= best_threshold:
                best_left.append(idx)
            else:
                best_right.append(idx)

        my_idx = len(nodes)
        nodes.append([best_feature, best_threshold, 0, 0])
        left_child = build_node(best_left, depth + 1, nodes)
        right_child = build_node(best_right, depth + 1, nodes)
        nodes[my_idx] = [best_feature, best_threshold, left_child, right_child]
        return my_idx

    for t in range(num_trees):
        sample = [int(rand() * n) for _ in range(n)]
        nodes: list[list[float | int]] = []
        build_node(sample, 0, nodes)
        trees.append(nodes)
        if progress_cb:
            progress_cb(t + 1, num_trees, f"Built decision tree {t + 1} of {num_trees}")

    return {"kind": "forest", "version": 1, "trees": trees}


def train_model(
    algorithm: str,
    rows: list[tuple[str, int]] | list[list],
    progress_cb: Callable[[str, int, int, str], None] | None = None,
) -> dict[str, Any]:
    if algorithm not in ALGORITHMS:
        raise ValueError("Choose a supported model.")
    if not rows:
        raise ValueError("The training selection must include both normal and suspicious rows.")

    queries = [str(r[0]) for r in rows]
    labels = [1 if int(r[1]) == 1 else 0 for r in rows]
    if set(labels) != {0, 1}:
        raise ValueError("The training selection must include both normal and suspicious rows.")

    if HAS_SKLEARN and _HASHING_VEC is not None:
        if progress_cb:
            progress_cb("vectorizing", len(queries), len(queries), f"Vectorized {len(queries):,} / {len(queries):,} queries (scikit-learn)")
        matrix = _HASHING_VEC.transform(queries)
        if progress_cb:
            progress_cb("training", 0, 1, f"Fitting {ALGORITHMS[algorithm][0]} (scikit-learn)…")

        if algorithm == "forest":
            estimator = RandomForestClassifier(
                n_estimators=24,
                max_depth=10,
                max_features=64,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
                n_jobs=1,
            )
            estimator.fit(matrix, labels)
            trees: list[list[list[float | int]]] = []
            for member in estimator.estimators_:
                tree = member.tree_
                trees.append(
                    [
                        [
                            int(tree.feature[node]),
                            float(tree.threshold[node]),
                            int(tree.children_left[node]),
                            int(tree.children_right[node]),
                        ]
                        if tree.children_left[node] >= 0
                        else [float(tree.value[node, 0, 1] / tree.value[node, 0].sum())]
                        for node in range(tree.node_count)
                    ]
                )
            if progress_cb:
                progress_cb("training", len(trees), len(trees), f"Built decision tree {len(trees)} of {len(trees)}")
            return {"kind": "forest", "version": 1, "trees": trees}

        if algorithm == "bayes":
            estimator = ComplementNB().fit(matrix, labels)
            weights = estimator.feature_log_prob_[1] - estimator.feature_log_prob_[0]
            intercept = 0.0
        elif algorithm == "logistic":
            estimator = LogisticRegression(max_iter=350, solver="liblinear", class_weight="balanced", random_state=42)
            estimator.fit(matrix, labels)
            weights, intercept = estimator.coef_[0], float(estimator.intercept_[0])
        else:
            estimator = LinearSVC(class_weight="balanced", random_state=42)
            estimator.fit(matrix, labels)
            weights, intercept = estimator.coef_[0], float(estimator.intercept_[0])

        if progress_cb:
            progress_cb("training", 1, 1, f"Completed {ALGORITHMS[algorithm][0]} fit")
        return {
            "kind": algorithm,
            "version": 1,
            "coef": weights.round(8).tolist(),
            "bias": round(intercept, 8),
        }

    # Pure-Python 3.11+ path
    vectors: list[dict[int, float]] = []
    total = len(queries)
    for idx, q in enumerate(queries):
        vectors.append(vectorize_query(q))
        if progress_cb and ((idx + 1) % 2500 == 0 or idx + 1 == total):
            progress_cb("vectorizing", idx + 1, total, f"Vectorized {idx + 1:,} / {total:,} queries")

    def on_train(done: int, tot: int, msg: str) -> None:
        if progress_cb:
            progress_cb("training", done, tot, msg)

    if algorithm == "forest":
        return _train_forest_python(vectors, labels, on_train)
    if algorithm == "bayes":
        return _train_bayes_python(vectors, labels, on_train)
    return _train_linear_python(algorithm, vectors, labels, on_train)


def score_queries(model: dict[str, Any], queries: list[str]) -> list[float]:
    if not queries:
        return []

    if HAS_SKLEARN and _HASHING_VEC is not None:
        matrix = _HASHING_VEC.transform(queries)
        if model["kind"] == "forest":
            results: list[float] = []
            trees = model["trees"]
            for row in matrix:
                features = dict(zip(row.indices, row.data))
                total = 0.0
                for tree in trees:
                    node = tree[0]
                    while len(node) == 4:
                        feature, threshold, left, right = node
                        node = tree[left if features.get(feature, 0.0) <= threshold else right]
                    total += node[0]
                results.append(float(total / len(trees)))
            return results
        raw = matrix @ np.asarray(model["coef"], dtype=np.float64) + float(model["bias"])
        clipped = np.clip(raw, -60.0, 60.0)
        return (1.0 / (1.0 + np.exp(-clipped))).tolist()

    if model["kind"] == "forest":
        trees = model["trees"]
        num_trees = len(trees)
        out: list[float] = []
        for q in queries:
            features = vectorize_query(q)
            total = 0.0
            for tree in trees:
                node = tree[0]
                while len(node) == 4:
                    feature, threshold, left, right = node
                    node = tree[left if features.get(feature, 0.0) <= threshold else right]
                total += node[0]
            out.append(total / num_trees)
        return out

    coef = model["coef"]
    bias = float(model["bias"])
    out = []
    for q in queries:
        features = vectorize_query(q)
        raw = bias
        for idx, val in features.items():
            raw += val * coef[idx]
        clipped = max(-60.0, min(60.0, raw))
        out.append(1.0 / (1.0 + math.exp(-clipped)))
    return out


def evaluate(rows: list[tuple[str, int]] | list[list], probabilities: list[float]) -> dict[str, Any]:
    expected = [1 if int(r[1]) == 1 else 0 for r in rows]
    total = len(expected)
    if HAS_SKLEARN:
        predicted = np.asarray(probabilities, dtype=np.float64) > 0.5
        precision, recall, f1, _ = precision_recall_fscore_support(expected, predicted, average="binary", zero_division=0)
        tn, fp, fn, tp = confusion_matrix(expected, predicted, labels=[0, 1]).ravel()
        return {
            "rows": total,
            "accuracy": round(100.0 * float(accuracy_score(expected, predicted)), 2),
            "precision": round(100.0 * float(precision), 2),
            "recall": round(100.0 * float(recall), 2),
            "f1": round(100.0 * float(f1), 2),
            "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        }

    tp = fp = tn = fn = 0
    for y, p in zip(expected, probabilities):
        pred = 1 if p > 0.5 else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 0:
            tn += 1
        elif y == 0 and pred == 1:
            fp += 1
        else:
            fn += 1

    acc = ((tp + tn) / total * 100.0) if total > 0 else 0.0
    prec = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
    rec = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {
        "rows": total,
        "accuracy": round(acc, 2),
        "precision": round(prec, 2),
        "recall": round(rec, 2),
        "f1": round(f1, 2),
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def detection_result(query: str, probability: float, model_id: str, inclusive: bool = False) -> dict[str, Any]:
    prediction = 1 if (probability >= THRESHOLD if inclusive else probability > THRESHOLD) else 0
    return {
        "query": query,
        "prediction": prediction,
        "confidence": round(float(probability), 4),
        "verdict": "Suspicious" if prediction == 1 else "Normal",
        "attack_type": classify_attack_type(query) if prediction == 1 else None,
        "detector": model_id,
    }


@lru_cache(maxsize=8)
def load_default_artifacts(base_dir: str) -> dict[str, Any]:
    artifact_path = Path(base_dir) / "ml" / "artifacts" / "model_lab.json"
    if not artifact_path.exists():
        return {}
    return json.loads(artifact_path.read_text(encoding="utf-8"))


@lru_cache(maxsize=4)
def _load_sklearn_pickle(base_dir: str):
    if not HAS_SKLEARN:
        return None
    artifacts_dir = Path(base_dir) / "ml" / "artifacts"
    model_path = artifacts_dir / "ML_model.pkl"
    vec_path = artifacts_dir / "vectorizer.joblib"
    if not model_path.exists() or not vec_path.exists():
        return None
    return joblib.load(model_path), joblib.load(vec_path)


def detect_with_default(query: str, base_dir: str = ".") -> dict[str, Any]:
    clean = "" if query is None else str(query)
    loaded = _load_sklearn_pickle(str(Path(base_dir).resolve()))
    if loaded is not None:
        model, vectorizer = loaded
        X = vectorizer.transform([clean])
        proba = float(model.predict_proba(X)[0][1])
        return detection_result(clean, proba, DEFAULT_MODEL_ID, inclusive=True)

    defaults = load_default_artifacts(str(Path(base_dir).resolve()))
    backbone = (
        (defaults.get("default-svm") or {}).get("model")
        or (defaults.get("default-bayes") or {}).get("model")
        or (defaults.get("default-forest") or {}).get("model")
    )
    if backbone:
        prob = score_queries(backbone, [clean])[0]
        return detection_result(clean, prob, DEFAULT_MODEL_ID, inclusive=True)

    matched = classify_attack_type(clean) != "Generic / Obfuscated"
    return detection_result(clean, 0.92 if matched else 0.08, DEFAULT_MODEL_ID, inclusive=True)
