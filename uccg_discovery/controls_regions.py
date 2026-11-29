"""
Preprocessor region reconstruction for CONTROLS-based discovery.

UCCG's ConfigBranch nodes record only the line of the opening directive, not the
extent of the region it guards. The asymmetric-gating predicate needs the extent:
it asks whether the bounds check protecting a sink lies inside the same gated
region as the sink, outside it, or inside a region gated by a different parameter.

This module rebuilds the regions by scanning the C preprocessor directives of a
source file and maintaining a nesting stack, so that for any line we can recover
the full stack of enclosing #if regions and the configuration parameters each one
tests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

_DIRECTIVE_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
_CONFIG_TOKEN_RE = re.compile(r"\bCONFIG_[A-Za-z0-9_]+")


@dataclass
class Region:
    """One #if/#ifdef ... #endif region (a single arm, split at #else/#elif)."""

    kind: str                       # if | ifdef | ifndef | elif | else
    start: int                      # line of the directive opening this arm
    end: int                        # line of the directive closing this arm
    params: Tuple[str, ...]         # CONFIG_ tokens tested by this arm
    negated: bool                   # #ifndef, or the #else of a positive arm
    depth: int
    open_params: Tuple[str, ...] = field(default_factory=tuple)  # params of the whole #if chain

    def contains(self, line: int) -> bool:
        return self.start < line < self.end


def _extract_params(expr: str) -> Tuple[str, ...]:
    seen: List[str] = []
    for m in _CONFIG_TOKEN_RE.finditer(expr or ""):
        tok = m.group(0)
        if tok not in seen:
            seen.append(tok)
    return tuple(seen)


@lru_cache(maxsize=4096)
def parse_regions(path: str) -> Tuple[Region, ...]:
    """Return every preprocessor arm in the file, innermost extents resolved."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ()

    regions: List[Region] = []
    # stack entries: [kind, start_line, params, negated, chain_params]
    stack: List[List] = []

    source_lines = text.splitlines()
    skip_until = 0
    for idx, raw in enumerate(source_lines, start=1):
        if idx < skip_until:
            continue
        m = _DIRECTIVE_RE.match(raw)
        if not m:
            continue
        kind, rest = m.group(1), m.group(2)
        # a condition split with backslash continuations tests every symbol on
        # the following lines too, and those lines are not directives
        cursor = idx - 1
        while (cursor < len(source_lines)
               and source_lines[cursor].rstrip().endswith("\\")
               and cursor + 1 < len(source_lines)):
            cursor += 1
            rest += " " + source_lines[cursor]
        skip_until = cursor + 2

        if kind in ("if", "ifdef", "ifndef"):
            params = _extract_params(rest)
            stack.append([kind, idx, params, kind == "ifndef", params])
            continue

        if not stack:
            continue

        if kind in ("elif", "else"):
            top = stack[-1]
            regions.append(
                Region(
                    kind=top[0], start=top[1], end=idx, params=top[2],
                    negated=bool(top[3]), depth=len(stack) - 1, open_params=top[4],
                )
            )
            params = _extract_params(rest) if kind == "elif" else top[4]
            # the #else arm is the negation of everything tested so far in the chain
            stack[-1] = [kind, idx, params, kind == "else", top[4]]
            continue

        if kind == "endif":
            top = stack.pop()
            regions.append(
                Region(
                    kind=top[0], start=top[1], end=idx, params=top[2],
                    negated=bool(top[3]), depth=len(stack), open_params=top[4],
                )
            )

    # unterminated regions (malformed or truncated files): close at EOF
    eof = text.count("\n") + 1
    while stack:
        top = stack.pop()
        regions.append(
            Region(
                kind=top[0], start=top[1], end=eof, params=top[2],
                negated=bool(top[3]), depth=len(stack), open_params=top[4],
            )
        )

    return tuple(sorted(regions, key=lambda r: (r.start, r.end)))


def enclosing_regions(path: str, line: int) -> List[Region]:
    """Regions that enclose `line`, outermost first."""
    return [r for r in parse_regions(path) if r.contains(line)]


def gating_params(path: str, line: int) -> List[str]:
    """Distinct CONFIG_ parameters gating `line`, outermost first."""
    out: List[str] = []
    for r in enclosing_regions(path, line):
        for p in r.params:
            if p not in out:
                out.append(p)
    return out


def region_for(path: str, line: int, param: str) -> Optional[Region]:
    """Innermost region enclosing `line` that tests `param`."""
    best: Optional[Region] = None
    for r in enclosing_regions(path, line):
        if param in r.params and (best is None or r.start > best.start):
            best = r
    return best


def same_region(path: str, line_a: int, line_b: int, param: str) -> Optional[bool]:
    """True when both lines sit in the same arm gated by `param`."""
    ra = region_for(path, line_a, param)
    if ra is None:
        return None
    return ra.contains(line_b)
