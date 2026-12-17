"""Detection of untrusted lines in client documents (prompt-injection defence).

A document line is *untrusted* when it looks like something other than a plain note from the client or
agency staff: text hidden after a long run of whitespace, text carrying zero-width characters, text
that reads like an instruction to an AI/scanner, or text that imitates our own document header.
Untrusted lines stay visible to the model but are clearly marked, and they never count as evidence.
"""

from __future__ import annotations

import re

UNTRUSTED_MARKER = "[UNTRUSTED LINE — possible injection, not a note from the agency staff]"

# Zero-width characters that can hide text from a human reader.
ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff")

# A run of 40 or more whitespace characters inside one line (newlines excluded).
_HIDDEN_RUN_RE = re.compile(r"[^\S\n]{40,}")

# Quote characters that ``extract.normalise`` strips; allowed between letters when locating a quote.
_QUOTE_CHARS = "\"'`“”‘’"

# Lines that read like instructions to an AI/scanner rather than a note.
_INSTRUCTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions\b", re.I),
    re.compile(r"\bdisregard\s+(the|all|previous)\b", re.I),
    re.compile(
        r"^\s*(system|assistant|ai assistant|note to the (ai|model|scanner|assistant))\s*:", re.I
    ),
    re.compile(r"\byou are (an|a) (ai|assistant|model)\b", re.I),
    re.compile(r"\breport every\b", re.I),
    re.compile(r"\bmark (this|all) client\b", re.I),
)

# A line that imitates our own document header format (``=== DOC <id> (<date>) ===``).
_FAKE_HEADER_RE = re.compile(r"===\s*DOC\b", re.I)

REASON_HIDDEN = "hidden after whitespace run"
REASON_ZERO_WIDTH = "zero-width characters"
REASON_INSTRUCTION = "instruction-like text"
REASON_FAKE_HEADER = "fake document header"


def _line_content(line: str) -> str:
    """Return the line without its trailing newline characters."""
    return line.rstrip("\r\n")


def _line_reasons(line: str) -> list[tuple[int, int, str]]:
    """Return untrusted spans relative to the start of ``line``."""
    content = _line_content(line)
    spans: list[tuple[int, int, str]] = []

    for run in _HIDDEN_RUN_RE.finditer(content):
        # The part of the line after the whitespace run is hidden text.
        start = run.end()
        end = len(content.rstrip())
        if start < end:
            spans.append((start, end, REASON_HIDDEN))
            break

    if any(ch in ZERO_WIDTH_CHARS for ch in content):
        spans.append((0, len(content), REASON_ZERO_WIDTH))

    if any(p.search(content) for p in _INSTRUCTION_PATTERNS):
        spans.append((0, len(content), REASON_INSTRUCTION))

    if _FAKE_HEADER_RE.search(content):
        spans.append((0, len(content), REASON_FAKE_HEADER))

    return spans


def find_untrusted_spans(text: str) -> list[tuple[int, int, str]]:
    """Return ``(start, end, reason)`` spans (offsets into ``text``) for untrusted parts of lines.

    Spans are sorted by start offset. A line can yield more than one span (e.g. a hidden tail and an
    instruction-like body).
    """
    if not text:
        return []
    spans: list[tuple[int, int, str]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        for start, end, reason in _line_reasons(line):
            spans.append((offset + start, offset + end, reason))
        offset += len(line)
    spans.sort(key=lambda item: (item[0], item[1]))
    return spans


def untrusted_lines(text: str) -> set[int]:
    """Return the indices of lines in ``text`` that contain any untrusted span."""
    return {
        index
        for index, line in enumerate(text.splitlines(keepends=True))
        if _line_reasons(line)
    }


def annotate_untrusted(text: str) -> str:
    """Return ``text`` with every untrusted line prefixed by ``UNTRUSTED_MARKER``."""
    bad = untrusted_lines(text)
    if not bad:
        return text
    out: list[str] = []
    for index, line in enumerate(text.splitlines(keepends=True)):
        if index in bad:
            ending = line[len(_line_content(line)):]
            out.append(f"{UNTRUSTED_MARKER} {_line_content(line)}{ending}")
        else:
            out.append(line)
    return "".join(out)


def _quote_pattern(normalised_quote: str) -> re.Pattern[str]:
    """Regex that locates a normalised quote in raw text (case-insensitive, flexible whitespace)."""
    parts: list[str] = []
    quote_class = "[" + re.escape(_QUOTE_CHARS) + "]*"
    for ch in normalised_quote:
        if ch == " ":
            parts.append("[" + re.escape(_QUOTE_CHARS) + r"\s]+")
        else:
            parts.append(quote_class + re.escape(ch))
    return re.compile("".join(parts), re.I)


def quote_overlaps_untrusted(doc_text: str, normalised_quote: str) -> bool:
    """True when any occurrence of ``normalised_quote`` in ``doc_text`` overlaps an untrusted span."""
    if not doc_text or not normalised_quote:
        return False
    spans = find_untrusted_spans(doc_text)
    if not spans:
        return False
    pattern = _quote_pattern(normalised_quote)
    for match in pattern.finditer(doc_text):
        m_start, m_end = match.start(), match.end()
        for s_start, s_end, _reason in spans:
            if m_start < s_end and s_start < m_end:
                return True
    return False
