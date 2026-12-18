"""SQL-Sniffer Python ML worker & CLI entry point.

Modes:
  python3 ml/engine.py --worker   Persistent JSONL stdin/stdout worker for fast inference/eval.
  python3 ml/engine.py --train    One-shot isolated training subprocess with live progress lines.
  python3 ml/engine.py info       Print Python ML runtime capability JSON.
  python3 ml/engine.py detect <q> Score a single query from the CLI.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = str(Path(__file__).resolve().parents[1])
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from ml.model_lab import (  # noqa: E402
    detect_with_default,
    evaluate,
    score_queries,
    train_model,
    validate_model,
)
from ml.normalize import normalize_query  # noqa: E402
from ml.preprocess import HAS_SKLEARN  # noqa: E402
from ml.research import ATTACK_TYPE_METHOD, explain_query, run_research_benchmark  # noqa: E402


def _runtime_info() -> dict[str, Any]:
    sklearn_version = None
    if HAS_SKLEARN:
        try:
            import sklearn  # type: ignore
            sklearn_version = sklearn.__version__
        except Exception:
            sklearn_version = None
    return {
        "engine": "python",
        "python_version": platform.python_version(),
        "backend": "scikit-learn" if HAS_SKLEARN else "python-stdlib",
        "sklearn_available": HAS_SKLEARN,
        "sklearn_version": sklearn_version,
        "attack_type_method": ATTACK_TYPE_METHOD,
        "pid": os.getpid(),
    }


def _handle_request(req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    if op == "info":
        return {"ok": True, **_runtime_info()}

    if op == "detect_default":
        query = str(req.get("query") or "")
        base_dir = str(req.get("base_dir") or ROOT_DIR)
        result = detect_with_default(query, base_dir)
        norm = normalize_query(query)
        result["attack_type_method"] = ATTACK_TYPE_METHOD
        result["normalized_query"] = norm["normalized"]
        result["normalization_changed"] = norm["changed"]
        return {"ok": True, "result": result}

    if op == "detect_default_batch":
        queries = [str(q) for q in (req.get("queries") or [])]
        base_dir = str(req.get("base_dir") or ROOT_DIR)
        results = [detect_with_default(q, base_dir) for q in queries]
        return {"ok": True, "results": results}

    if op == "explain":
        query = str(req.get("query") or "")
        top_k = max(1, min(16, int(req.get("top_k") or 8)))
        return {"ok": True, "explanation": explain_query(query, top_k=top_k)}

    if op == "research_benchmark":
        return {"ok": True, "research": run_research_benchmark()}

    if op == "score":
        model = validate_model(req.get("model"))
        queries = [str(q) for q in (req.get("queries") or [])]
        return {"ok": True, "probabilities": score_queries(model, queries)}

    if op == "evaluate":
        rows = req.get("rows") or []
        probabilities = [float(p) for p in (req.get("probabilities") or [])]
        return {"ok": True, "metrics": evaluate(rows, probabilities)}

    if op == "train":
        algorithm = str(req.get("algorithm") or "")
        rows = req.get("rows") or []
        model = train_model(algorithm, rows)
        return {"ok": True, "model": model, "backend": _runtime_info()["backend"]}

    return {"ok": False, "error": f"Unknown ML operation: {op}"}


def _run_worker() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req_id = None
        try:
            req = json.loads(raw)
            req_id = req.get("id")
            resp = _handle_request(req)
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}
        if req_id is not None:
            resp["id"] = req_id
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


def _run_train_subprocess() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        sys.stdout.write(json.dumps({"type": "result", "ok": False, "error": "Empty training payload."}) + "\n")
        sys.stdout.flush()
        return 1

    try:
        req = json.loads(raw)
        algorithm = str(req.get("algorithm") or "")
        rows = req.get("rows") or []

        def on_progress(phase: str, done: int, total: int, detail: str) -> None:
            sys.stdout.write(
                json.dumps(
                    {
                        "type": "progress",
                        "phase": phase,
                        "done": done,
                        "total": total,
                        "detail": detail,
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
            sys.stdout.flush()

        model = train_model(algorithm, rows, progress_cb=on_progress)
        sys.stdout.write(
            json.dumps(
                {
                    "type": "result",
                    "ok": True,
                    "model": model,
                    "backend": _runtime_info()["backend"],
                },
                separators=(",", ":"),
            )
            + "\n"
        )
        sys.stdout.flush()
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"type": "result", "ok": False, "error": str(exc)}) + "\n")
        sys.stdout.flush()
        return 1


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--worker":
        return _run_worker()
    if len(argv) >= 2 and argv[1] == "--train":
        return _run_train_subprocess()
    if len(argv) >= 2 and argv[1] == "info":
        print(json.dumps(_runtime_info(), indent=2))
        return 0
    if len(argv) >= 3 and argv[1] == "detect":
        print(json.dumps(detect_with_default(argv[2], ROOT_DIR), indent=2))
        return 0
    print("Usage: python3 ml/engine.py [--worker | --train | info | detect <query>]", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
