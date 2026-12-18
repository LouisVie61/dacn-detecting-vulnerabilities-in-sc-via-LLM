"""Find duplicate code across samples: exact (after normalizing) and near (token shingles).

Normalizing drops comments and whitespace, so two files that differ only there count as the
same. Near duplicates use exact Jaccard similarity on 5-token shingles; dataset sizes in this
project (hundreds of files) make the exact pairwise comparison affordable.
"""

import hashlib
import re

from vulnbench.domain.services.source_sanitizing import blank_comments

_TOKEN = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*|\d+|\S")


def code_tokens(text: str) -> list[str]:
    return _TOKEN.findall(blank_comments(text))


def normalized_hash(text: str) -> str:
    return hashlib.sha256(" ".join(code_tokens(text)).encode()).hexdigest()


def shingles(text: str, size: int = 5) -> frozenset[str]:
    tokens = code_tokens(text)
    if len(tokens) <= size:
        return frozenset({" ".join(tokens)})
    return frozenset(" ".join(tokens[i : i + size]) for i in range(len(tokens) - size + 1))


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)
