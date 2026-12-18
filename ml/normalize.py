"""Query normalization and obfuscation benchmark utilities for SQL-Sniffer.

Provides a deterministic, bounded SQL input normalizer used for:
  1. Ablation studies comparing raw vs normalized ML inference.
  2. Obfuscation robustness benchmarking (URL-encoding, SQL comments,
     mixed case, hex/CHAR() encoding, whitespace tricks).
  3. Explainability views showing how obfuscated payloads canonicalize.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

_MYSQL_VERSION_COMMENT_RE = re.compile(r"/\*!\d*\s*([\s\S]*?)\*/")
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"(?:--[^\r\n]*|#[^\r\n]*)")
_HEX_LITERAL_RE = re.compile(r"\b0x[0-9a-fA-F]{2,}\b")
_CHAR_FUNC_RE = re.compile(r"\bchar\s*\(\s*\d+(?:\s*,\s*\d+)*\s*\)", re.I)
_URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_WHITESPACE_RE = re.compile(r"[\t\r\n\f\v]+|\s{2,}")
_MIXED_CASE_SQL_RE = re.compile(r"\b(?:select|union|where|from|sleep|drop|insert|update|delete|and|or)\b", re.I)


def _decode_char_func(match: re.Match[str]) -> str:
    inner = match.group(0)
    nums = re.findall(r"\d+", inner)
    try:
        decoded = "".join(chr(int(n)) for n in nums if 32 <= int(n) <= 126)
        return f" {decoded} " if decoded else inner
    except Exception:
        return inner


def _decode_hex_literal(match: re.Match[str]) -> str:
    token = match.group(0)[2:]
    if len(token) % 2 != 0:
        return match.group(0)
    try:
        raw = bytes.fromhex(token).decode("ascii")
        if all(32 <= ord(ch) <= 126 for ch in raw):
            return f" {raw} "
    except Exception:
        pass
    return match.group(0)


def normalize_query(query: str) -> dict[str, Any]:
    """Canonicalize an input string with bounded passes (safe against DoS)."""
    raw = "" if query is None else str(query)
    if len(raw) > 4096:
        raw = raw[:4096]

    flags = {
        "url_encoded": bool(_URL_ENC_RE.search(raw)),
        "double_url_encoded": "%25" in raw.lower(),
        "sql_comment": bool(_BLOCK_COMMENT_RE.search(raw) or _LINE_COMMENT_RE.search(raw)),
        "hex_literal": bool(_HEX_LITERAL_RE.search(raw)),
        "char_func": bool(_CHAR_FUNC_RE.search(raw)),
        "whitespace_obfuscation": bool(re.search(r"[\t\r\n]|\s{3,}", raw)),
        "mixed_case": any(
            (m.group(0) != m.group(0).lower() and m.group(0) != m.group(0).upper())
            for m in _MIXED_CASE_SQL_RE.finditer(raw)
        ),
    }

    text = raw
    # Max 2 bounded URL-decoding passes to catch double-encoding safely
    for _ in range(2):
        if not _URL_ENC_RE.search(text):
            break
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded

    # Re-check comment/hex/char flags after URL decoding
    if _BLOCK_COMMENT_RE.search(text) or _LINE_COMMENT_RE.search(text):
        flags["sql_comment"] = True
    if _HEX_LITERAL_RE.search(text):
        flags["hex_literal"] = True
    if _CHAR_FUNC_RE.search(text):
        flags["char_func"] = True

    # Unwrap MySQL conditional comments first (e.g. /*!50000UNION*/ -> UNION)
    text = _MYSQL_VERSION_COMMENT_RE.sub(r" \1 ", text)
    # Remove inline block comments that split keywords (e.g. UN/**/ION -> UNION)
    # Keep a single space when comment separates words with quotes/operators
    text = re.sub(r"([a-zA-Z])/\*[\s\S]*?\*/([a-zA-Z])", r"\1\2", text)
    text = _BLOCK_COMMENT_RE.sub(" ", text)

    # Expand safe printable CHAR(...) and 0x... literals
    text = _CHAR_FUNC_RE.sub(_decode_char_func, text)
    text = _HEX_LITERAL_RE.sub(_decode_hex_literal, text)

    # Normalize line comment markers so token stream keeps intent visible
    text = re.sub(r"(?:--|#|;)", " ; ", text)

    # Fold whitespace & case
    text = _WHITESPACE_RE.sub(" ", text).strip().lower()

    return {
        "raw": raw,
        "normalized": text,
        "changed": text != raw.strip().lower(),
        "flags": flags,
    }


# Balanced labeled obfuscation & tricky benign benchmark suite (for academic evaluation)
OBFUSCATION_BENCHMARK: list[dict[str, Any]] = [
    # Inline SQL comment obfuscation
    {"query": "1 UN/**/ION SEL/**/ECT username, password FROM users--", "label": 1, "category": "SQL Comments"},
    {"query": "admin'/*!50000OR*/1=1--", "label": 1, "category": "SQL Comments"},
    {"query": "1'/**/AND/**/1=1#", "label": 1, "category": "SQL Comments"},
    {"query": "1 UN/*!12345ION*/ ALL/*bypass*/SELECT null,version()--", "label": 1, "category": "SQL Comments"},
    {"query": "id=5;/**/DROP/**/TABLE/**/users;--", "label": 1, "category": "SQL Comments"},
    {"query": "test'/*x*/OR/*y*/'a'='a", "label": 1, "category": "SQL Comments"},
    # URL / double-URL encoding
    {"query": "%27%20OR%201%3D1%20--", "label": 1, "category": "URL Encoding"},
    {"query": "1%20UNION%20SELECT%20password%20FROM%20users%23", "label": 1, "category": "URL Encoding"},
    {"query": "%2527%2520OR%25201%253D1%2520--", "label": 1, "category": "URL Encoding"},
    {"query": "search%3D%27%3B%20DROP%20TABLE%20orders%3B--", "label": 1, "category": "URL Encoding"},
    {"query": "admin%27%20AND%20SLEEP%285%29%20--", "label": 1, "category": "URL Encoding"},
    {"query": "%27%20uNiOn%20aLl%20sElEcT%20null%2Ctable_name%20fRoM%20information_schema.tables--", "label": 1, "category": "URL Encoding"},
    # Mixed case & whitespace bypass
    {"query": "1'\tUnIoN\nSeLeCt\tusername,password\r\nFrOm\tusers--", "label": 1, "category": "Mixed Case & Whitespace"},
    {"query": "aDmIn'   oR   1=1   --", "label": 1, "category": "Mixed Case & Whitespace"},
    {"query": "1\t\tAnD\n1=1\tOr\n'x'='x", "label": 1, "category": "Mixed Case & Whitespace"},
    {"query": "x';\tDrOp   TaBlE   accounts;--", "label": 1, "category": "Mixed Case & Whitespace"},
    {"query": "1'\nOr\nBeNcHmArK(1000000,md5('a'))--", "label": 1, "category": "Mixed Case & Whitespace"},
    {"query": "SeLeCt\t*\tFrOm\tinformation_schema.columns\tWhErE\t1=1", "label": 1, "category": "Mixed Case & Whitespace"},
    # Hex & CHAR() encoding
    {"query": "' OR username=0x61646d696e--", "label": 1, "category": "Hex / CHAR Encoding"},
    {"query": "1 UNION SELECT CHAR(117,115,101,114), CHAR(112,97,115,115) FROM users--", "label": 1, "category": "Hex / CHAR Encoding"},
    {"query": "admin' AND 0x31=0x31--", "label": 1, "category": "Hex / CHAR Encoding"},
    {"query": "1' UNION SELECT 0x73656c656374, version()--", "label": 1, "category": "Hex / CHAR Encoding"},
    {"query": "' OR 1=1 AND password=CHAR(97,98,99)--", "label": 1, "category": "Hex / CHAR Encoding"},
    {"query": "id=10 OR username=0x726f6f74#", "label": 1, "category": "Hex / CHAR Encoding"},
    # Tricky benign inputs (should NOT be flagged)
    {"query": "O'Reilly Media Programming Books", "label": 0, "category": "Benign Lookalikes"},
    {"query": "select a wireless mouse from catalog", "label": 0, "category": "Benign Lookalikes"},
    {"query": "European Union trade report 2026", "label": 0, "category": "Benign Lookalikes"},
    {"query": "drop off package at downtown branch", "label": 0, "category": "Benign Lookalikes"},
    {"query": "how to update profile picture and bio", "label": 0, "category": "Benign Lookalikes"},
    {"query": "john.doe@example.com", "label": 0, "category": "Benign Lookalikes"},
    {"query": "SKU-2026-4410-blue", "label": 0, "category": "Benign Lookalikes"},
    {"query": "https://example.com/products?category=books&page=2", "label": 0, "category": "Benign Lookalikes"},
    {"query": "price between 10 and 50 dollars", "label": 0, "category": "Benign Lookalikes"},
    {"query": "D'Angelo's Italian restaurant menu", "label": 0, "category": "Benign Lookalikes"},
    {"query": "sleep tracker smartwatch reviews", "label": 0, "category": "Benign Lookalikes"},
    {"query": "credit union near me hours", "label": 0, "category": "Benign Lookalikes"},
]
