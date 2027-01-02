"""Safe Sigma-subset YAML compiler supporting boolean expressions and modifiers."""

from __future__ import annotations

import re
from typing import Any

_COND_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_]*")
_VALID_COND_CHARS_RE = re.compile(r"^[A-Za-z0-9_()\s]+$")
MAX_SIGMA_COND_LEN = 1024
MAX_SIGMA_TOKENS = 128
MAX_SIGMA_DEPTH = 16


class SigmaCompileError(ValueError):
    """Raised when a Sigma detection definition cannot be compiled safely."""


def _compile_field_predicate(
    field_expr: str, expected: Any, validate_regex_fn: Any
) -> dict[str, Any]:
    parts = [p.strip() for p in str(field_expr).split("|") if p.strip()]
    if not parts:
        raise SigmaCompileError("Empty Sigma field expression.")
    field_name = parts[0]
    mods = parts[1:]

    match_all = "all" in mods
    op_mods = [m for m in mods if m != "all"]
    mod = op_mods[0] if op_mods else "equals"

    if mod not in {"equals", "contains", "startswith", "endswith", "re"}:
        raise SigmaCompileError(f"Unsupported Sigma modifier '|{mod}'.")

    op = "regex" if mod == "re" else mod
    if isinstance(expected, list):
        if not expected:
            raise SigmaCompileError(f"Empty value list for Sigma field '{field_name}'.")
        if op == "equals" and not match_all:
            return {"field": field_name, "op": "in", "value": expected}
        children: list[dict[str, Any]] = []
        for item in expected:
            if op == "regex":
                validate_regex_fn(str(item))
            children.append({"field": field_name, "op": op, "value": item})
        return {"all_of": children} if match_all else {"any_of": children}

    if op == "regex":
        validate_regex_fn(str(expected))
    return {"field": field_name, "op": op, "value": expected}


def _compile_selection_block(
    block: Any, validate_regex_fn: Any
) -> dict[str, Any]:
    if not isinstance(block, dict) or not block:
        raise SigmaCompileError("Sigma selection block must be a non-empty mapping.")
    clauses = [
        _compile_field_predicate(field_expr, expected, validate_regex_fn)
        for field_expr, expected in block.items()
    ]
    return clauses[0] if len(clauses) == 1 else {"all_of": clauses}


def compile_sigma_detection(
    detection: dict[str, Any], validate_regex_fn: Any
) -> dict[str, Any]:
    """Compile Sigma `detection` mapping (named selections + boolean condition) safely."""
    cond_expr = str(detection.get("condition") or "selection").strip()
    if len(cond_expr) > MAX_SIGMA_COND_LEN:
        raise SigmaCompileError("Sigma condition exceeds maximum allowed length (1024).")
    if not _VALID_COND_CHARS_RE.fullmatch(cond_expr):
        raise SigmaCompileError("Sigma condition contains unsupported characters or syntax.")
    tokens = _COND_TOKEN_RE.findall(cond_expr)
    if not tokens:
        raise SigmaCompileError("Empty Sigma condition expression.")
    if len(tokens) > MAX_SIGMA_TOKENS:
        raise SigmaCompileError("Sigma condition exceeds maximum token budget (128).")
    # Ensure exact token coverage with zero skipped numeric/unmatched fragments
    reconstructed = " ".join(tokens)
    compact_in = re.sub(r"\s+", "", cond_expr)
    compact_tok = reconstructed.replace(" ", "")
    if compact_in != compact_tok:
        raise SigmaCompileError("Sigma condition contains malformed tokens.")

    named_blocks: dict[str, dict[str, Any]] = {}
    for key, val in detection.items():
        if key == "condition":
            continue
        named_blocks[key] = _compile_selection_block(val, validate_regex_fn)

    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume(expected_tok: str | None = None) -> str:
        nonlocal pos
        tok = peek()
        if tok is None or (expected_tok is not None and tok.lower() != expected_tok):
            raise SigmaCompileError(f"Expected '{expected_tok}' in Sigma condition '{cond_expr}'.")
        pos += 1
        return tok

    def parse_or(depth: int = 0) -> dict[str, Any]:
        if depth > MAX_SIGMA_DEPTH:
            raise SigmaCompileError("Sigma condition exceeds maximum nesting depth (16).")
        nodes = [parse_and(depth + 1)]
        while (tok := peek()) is not None and tok.lower() == "or":
            consume("or")
            nodes.append(parse_and(depth + 1))
        return nodes[0] if len(nodes) == 1 else {"any_of": nodes}

    def parse_and(depth: int = 0) -> dict[str, Any]:
        if depth > MAX_SIGMA_DEPTH:
            raise SigmaCompileError("Sigma condition exceeds maximum nesting depth (16).")
        nodes = [parse_not(depth + 1)]
        while (tok := peek()) is not None and tok.lower() == "and":
            consume("and")
            nodes.append(parse_not(depth + 1))
        return nodes[0] if len(nodes) == 1 else {"all_of": nodes}

    def parse_not(depth: int = 0) -> dict[str, Any]:
        if depth > MAX_SIGMA_DEPTH:
            raise SigmaCompileError("Sigma condition exceeds maximum nesting depth (16).")
        if (tok := peek()) is not None and tok.lower() == "not":
            consume("not")
            return {"not": parse_not(depth + 1)}
        return parse_primary(depth + 1)

    def parse_primary(depth: int = 0) -> dict[str, Any]:
        if depth > MAX_SIGMA_DEPTH:
            raise SigmaCompileError("Sigma condition exceeds maximum nesting depth (16).")
        tok = peek()
        if tok is None:
            raise SigmaCompileError("Unexpected end of Sigma condition expression.")
        if tok == "(":
            consume("(")
            inner = parse_or(depth + 1)
            consume(")")
            return inner
        if tok.lower() in {"and", "or", "not", ")"}:
            raise SigmaCompileError(f"Unexpected token '{tok}' in Sigma condition.")
        consume()
        if tok not in named_blocks:
            raise SigmaCompileError(f"Sigma condition references undefined selection '{tok}'.")
        return named_blocks[tok]

    tree = parse_or(0)
    if pos != len(tokens):
        raise SigmaCompileError(f"Trailing tokens in Sigma condition '{cond_expr}'.")
    return tree
