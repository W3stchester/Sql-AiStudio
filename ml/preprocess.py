"""Shared preprocessing & feature extraction for SQL-Sniffer (Python ML).

Inspired by https://github.com/W3stchester/SQL-Injection (`ml/preprocess.py` &
`backend/model_lab.py`).

Supports two seamless execution backends:
  1. scikit-learn + pandas + numpy when installed (`ml/requirements.txt`),
     exposing `build_vectorizer()` (FeatureUnion of SQL-aware word 1-2 grams +
     char_wb 3-5 grams + VarianceThreshold) and `HashingVectorizer` (4096 features).
  2. Pure Python 3.11+ standard library fallback with an exact MurmurHash3_x86_32
     + char 2-4 gram L2-normalized HashingVectorizer so training and inference
     always run in Python even without external pip packages.
"""

from __future__ import annotations

import csv
import hashlib
import io
import math
import random
import re
from pathlib import Path
from typing import Iterable

try:
    import pandas as pd  # type: ignore
    from sklearn.feature_extraction.text import CountVectorizer, HashingVectorizer  # type: ignore
    from sklearn.feature_selection import VarianceThreshold  # type: ignore
    from sklearn.pipeline import FeatureUnion, Pipeline  # type: ignore

    HAS_SKLEARN = True
except Exception:
    pd = None  # type: ignore
    CountVectorizer = None  # type: ignore
    HashingVectorizer = None  # type: ignore
    VarianceThreshold = None  # type: ignore
    FeatureUnion = None  # type: ignore
    Pipeline = None  # type: ignore
    HAS_SKLEARN = False

FEATURES = 4096
MAX_QUERY = 4096
MAX_FILE = 2 * 1024 * 1024
MAX_ROWS = 35_000

# Words/identifiers OR any single non-word, non-space character (', ", -, =, ;, (, )...).
SQL_TOKEN_PATTERN = r"(?u)\b\w+\b|[^\w\s]"

CSV_LABELS: dict[str, int] = {
    "0": 0,
    "benign": 0,
    "normal": 0,
    "safe": 0,
    "1": 1,
    "malicious": 1,
    "suspicious": 1,
    "attack": 1,
    "sqli": 1,
}

ATTACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Tautology / Auth Bypass", re.compile(r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I)),
    ("Tautology / Auth Bypass", re.compile(r"['\"]\s*(or|and)\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+", re.I)),
    ("Union-based", re.compile(r"\bunion\b(\s+all)?\s+select\b", re.I)),
    ("Stacked Queries", re.compile(r";\s*(drop|insert|update|delete|create|alter|exec)\b", re.I)),
    ("Time-based Blind", re.compile(r"\b(sleep|pg_sleep|waitfor\s+delay|benchmark)\b", re.I)),
    ("Error-based", re.compile(r"\b(extractvalue|updatexml|utl_inaddr|convert\s*\(|cast\s*\()", re.I)),
    ("Command Execution", re.compile(r"\b(xp_cmdshell|exec\s*\(|sp_executesql)\b", re.I)),
    ("Comment Injection", re.compile(r"(--|#|/\*)", re.I)),
    ("Schema Enumeration", re.compile(r"\b(information_schema|sys\.|all_tables|table_name|version\s*\()", re.I)),
]

_MULTISPACE_RE = re.compile(r"\s\s+")


def classify_attack_type(query: str) -> str:
    for label, pattern in ATTACK_PATTERNS:
        if pattern.search(query):
            return label
    return "Generic / Obfuscated"


def fingerprint(query: str) -> str:
    return hashlib.sha256(query.strip().lower().encode("utf-8")).hexdigest()[:20]


def _int32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _imul32(a: int, b: int) -> int:
    return _int32((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF))


def _rotl32(x: int, r: int) -> int:
    u = x & 0xFFFFFFFF
    return _int32(((u << r) | (u >> (32 - r))) & 0xFFFFFFFF)


def murmurhash3_32(text: str, seed: int = 0) -> int:
    """Exact MurmurHash3_x86_32 matching sklearn.utils.murmurhash.murmurhash3_32(token, seed=0, positive=False)."""
    data = text.encode("utf-8")
    length = len(data)
    nblocks = length >> 2
    h1 = _int32(seed)
    c1 = -0x3361D2AF  # 0xcc9e2d51 signed 32-bit
    c2 = 0x1B873593

    for i in range(nblocks):
        offset = i << 2
        k1 = (
            data[offset]
            | (data[offset + 1] << 8)
            | (data[offset + 2] << 16)
            | (data[offset + 3] << 24)
        )
        k1 = _int32(k1)
        k1 = _imul32(k1, c1)
        k1 = _rotl32(k1, 15)
        k1 = _imul32(k1, c2)

        h1 = _int32(h1 ^ k1)
        h1 = _rotl32(h1, 13)
        h1 = _int32(_imul32(h1, 5) + -0x19AB949C)  # 0xe6546b64 signed 32-bit

    tail = nblocks << 2
    k1 = 0
    rem = length & 3
    if rem == 3:
        k1 ^= data[tail + 2] << 16
    if rem >= 2:
        k1 ^= data[tail + 1] << 8
    if rem >= 1:
        k1 ^= data[tail]
        k1 = _int32(k1)
        k1 = _imul32(k1, c1)
        k1 = _rotl32(k1, 15)
        k1 = _imul32(k1, c2)
        h1 = _int32(h1 ^ k1)

    h1 = _int32(h1 ^ length)
    u = h1 & 0xFFFFFFFF
    u ^= u >> 16
    u = (_imul32(u, -0x7A143595)) & 0xFFFFFFFF  # 0x85ebca6b
    u ^= u >> 13
    u = (_imul32(u, -0x3D4D51CB)) & 0xFFFFFFFF  # 0xc2b2ae35
    u ^= u >> 16
    return _int32(u)


def vectorize_query(query: str) -> dict[int, float]:
    """Exact scikit-learn HashingVectorizer(analyzer='char', ngram_range=(2, 4), n_features=4096, alternate_sign=False, norm='l2')."""
    normalized = _MULTISPACE_RE.sub(" ", query.lower())
    counts: dict[int, float] = {}
    text_len = len(normalized)
    max_n = min(4, text_len)

    for n in range(2, max_n + 1):
        limit = text_len - n + 1
        for i in range(limit):
            gram = normalized[i : i + n]
            h = murmurhash3_32(gram, 0)
            if h == -2147483648:
                h = 2147483647 - (FEATURES - 1)
            idx = abs(h) % FEATURES
            counts[idx] = counts.get(idx, 0.0) + 1.0

    sum_sq = sum(v * v for v in counts.values())
    if sum_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(sum_sq)
        for idx in list(counts.keys()):
            counts[idx] *= inv_norm
    return counts


def mulberry32(seed: int):
    state = seed & 0xFFFFFFFF

    def next_rand() -> float:
        nonlocal state
        state = (state + 0x6D2B79F5) & 0xFFFFFFFF
        t = state
        t = _imul32(t ^ (t >> 15), 1 | t) & 0xFFFFFFFF
        t = (t + (_imul32(t ^ (t >> 7), 61 | t) & 0xFFFFFFFF)) ^ t
        t &= 0xFFFFFFFF
        return ((t ^ (t >> 14)) & 0xFFFFFFFF) / 4294967296.0

    return next_rand


def split_rows(
    rows: list[tuple[str, int]] | list[list],
    percent: int,
    strategy: str,
    seed: int,
) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    if not isinstance(percent, int) or percent < 1 or percent > 100 or strategy not in {"first", "last", "random"}:
        raise ValueError("Choose a training percentage from 1 to 100 and a valid split.")
    total = len(rows)
    count = total if percent == 100 else min(total - 1, max(1, (total * percent) // 100))
    indices = list(range(total))
    if strategy == "last":
        indices.reverse()
    elif strategy == "random":
        rand = mulberry32(seed)
        for i in range(total - 1, 0, -1):
            j = int(rand() * (i + 1))
            indices[i], indices[j] = indices[j], indices[i]
    selected = set(indices[:count])
    training: list[tuple[str, int]] = []
    remaining: list[tuple[str, int]] = []
    for idx, row in enumerate(rows):
        pair = (str(row[0]), 1 if int(row[1]) == 1 else 0)
        if idx in selected:
            training.append(pair)
        else:
            remaining.append(pair)
    return training, remaining


def read_csv_rows(path: str | Path, max_rows: int | None = None) -> list[tuple[str, int]]:
    """Read a {Query, Label} UTF-8 CSV cleanly using Python's stdlib csv module."""
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        raise ValueError("CSV has no records.")
    columns = {col.strip().lower(): col for col in reader.fieldnames if col is not None}
    qcol = next((columns[k] for k in ("query", "text", "payload") if k in columns), None)
    lcol = next((columns[k] for k in ("label", "class", "target") if k in columns), None)
    if not qcol or not lcol:
        raise ValueError("CSV needs Query and Label columns.")

    rows: list[tuple[str, int]] = []
    for rec in reader:
        val = (rec.get(qcol) or "").strip()
        cat = (rec.get(lcol) or "").strip().lower()
        if not val or len(val) > MAX_QUERY or cat not in CSV_LABELS:
            continue
        rows.append((val, CSV_LABELS[cat]))
        if max_rows is not None and len(rows) >= max_rows:
            break
    if not rows:
        raise ValueError("CSV has no records.")
    return rows


def load_dataset(path: str | Path):
    """Load a {Query, Label} CSV robustly (pandas DataFrame if available, else list of dicts)."""
    if HAS_SKLEARN and pd is not None:
        df = pd.read_csv(path, encoding="utf-8", encoding_errors="replace")
        cols = {c.lower().strip(): c for c in df.columns}
        qcol = cols.get("query", df.columns[0])
        lcol = cols.get("label", df.columns[-1])
        df = df[[qcol, lcol]].rename(columns={qcol: "Query", lcol: "Label"})
        df["Query"] = df["Query"].astype(str)
        df = df.dropna(subset=["Query", "Label"])
        df = df[df["Query"].str.strip() != ""]
        df["Label"] = pd.to_numeric(df["Label"], errors="coerce")
        df = df.dropna(subset=["Label"])
        df["Label"] = df["Label"].astype(int)
        return df.reset_index(drop=True)
    return [{"Query": q, "Label": lbl} for q, lbl in read_csv_rows(path)]


def build_vectorizer():
    """Construct the (unfitted) scikit-learn feature pipeline from W3stchester/SQL-Injection."""
    if not HAS_SKLEARN:
        raise RuntimeError("scikit-learn is not installed in this Python environment.")
    word_vec = CountVectorizer(
        lowercase=True,
        token_pattern=SQL_TOKEN_PATTERN,
        ngram_range=(1, 2),
        min_df=2,
        max_features=50_000,
    )
    char_vec = CountVectorizer(
        lowercase=True,
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=3,
        max_features=60_000,
    )
    features = FeatureUnion([("word", word_vec), ("char", char_vec)])
    selector = VarianceThreshold(threshold=0.0)
    return Pipeline([("features", features), ("variance", selector)])


def build_hashing_vectorizer():
    if not HAS_SKLEARN:
        return None
    return HashingVectorizer(
        analyzer="char",
        ngram_range=(2, 4),
        n_features=FEATURES,
        alternate_sign=False,
        norm="l2",
    )


def deduplicate_rows(rows: Iterable[tuple[str, int]]) -> list[tuple[str, int]]:
    seen: set[tuple[str, int]] = set()
    out: list[tuple[str, int]] = []
    for q, lbl in rows:
        key = (str(q), int(lbl))
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out
