"""Zero-dependency strict YAML frontmatter parser for SKILL.md manifests."""

from __future__ import annotations

import re

_KEY_VALUE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$")


def _strip_bom_and_normalize(text: str) -> str:
    cleaned = text.lstrip("\ufeff")
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def _strip_inline_comment(value: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or value[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.strip()


def _parse_scalar(raw: str, warnings: list[str]) -> object:
    value = _strip_inline_comment(raw).strip()
    if not value:
        return ""
    if value.startswith("!!"):
        warnings.append(f"Ignored explicit YAML tag in frontmatter: {value.split()[0]}")
        return value
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        if len(value) >= 2:
            inner = value[1:-1]
            if value[0] == '"':
                inner = inner.replace('\\"', '"').replace("\\n", "\n")
            return inner
    lower = value.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in {"null", "~"}:
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part, warnings) for part in _split_inline_list(inner)]
    return value


def _split_inline_list(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    for idx, ch in enumerate(inner):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or inner[idx - 1] != "\\"):
            in_double = not in_double
        if ch == "," and not in_single and not in_double:
            parts.append("".join(buf).strip())
            buf.clear()
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _consume_block_scalar(
    lines: list[str], start_idx: int, style: str
) -> tuple[str, int]:
    collected: list[str] = []
    base_indent: int | None = None
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        if not line.strip():
            collected.append("")
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            break
        if base_indent is None:
            base_indent = indent
        if indent < base_indent:
            break
        collected.append(line[base_indent:])
        idx += 1

    while collected and collected[-1] == "":
        collected.pop()

    if style.startswith(">"):
        paragraphs: list[str] = []
        cur: list[str] = []
        for item in collected:
            if item == "":
                if cur:
                    paragraphs.append(" ".join(cur))
                    cur.clear()
                paragraphs.append("")
            else:
                cur.append(item.strip())
        if cur:
            paragraphs.append(" ".join(cur))
        text = "\n".join(paragraphs)
    else:
        text = "\n".join(collected)

    if not style.endswith("-") and style in {">", "|"} and text:
        text += "\n"
    return text, idx


def _consume_nested_block(
    lines: list[str], start_idx: int, warnings: list[str]
) -> tuple[object, int]:
    idx = start_idx
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].lstrip().startswith("#")):
        idx += 1
    if idx >= len(lines):
        return {}, idx

    first_indent = len(lines[idx]) - len(lines[idx].lstrip(" "))
    if first_indent == 0:
        return "", idx

    stripped = lines[idx].lstrip(" ")
    if stripped.startswith("- "):
        items: list[object] = []
        while idx < len(lines):
            line = lines[idx]
            if not line.strip() or line.lstrip().startswith("#"):
                idx += 1
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent < first_indent:
                break
            item_str = line.lstrip(" ")
            if not item_str.startswith("- "):
                break
            items.append(_parse_scalar(item_str[2:], warnings))
            idx += 1
        return items, idx

    mapping: dict[str, object] = {}
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent < first_indent:
            break
        m = _KEY_VALUE_RE.match(line.lstrip(" "))
        if not m:
            warnings.append(f"Ignored unrecognized nested frontmatter line: {line.strip()}")
            idx += 1
            continue
        mapping[m.group(1)] = _parse_scalar(m.group(2), warnings)
        idx += 1
    return mapping, idx


def parse_frontmatter(text: str) -> tuple[dict[str, object], str, list[str]]:
    """Parse YAML frontmatter safely without evaluating tags or executing code."""
    normalized = _strip_bom_and_normalize(text)
    lines = normalized.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, normalized, []

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in {"---", "..."}:
            end_idx = idx
            break

    if end_idx is None:
        return {}, normalized, ["Malformed frontmatter: missing closing '---' fence."]

    yaml_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    warnings: list[str] = []
    metadata: dict[str, object] = {}

    idx = 0
    while idx < len(yaml_lines):
        raw_line = yaml_lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if raw_line.startswith(" "):
            warnings.append(f"Unexpected indentation in frontmatter: {stripped}")
            idx += 1
            continue
        match = _KEY_VALUE_RE.match(raw_line)
        if not match:
            warnings.append(f"Malformed frontmatter line: {stripped}")
            idx += 1
            continue

        key, raw_val = match.group(1), match.group(2).strip()
        if raw_val in {">", ">-", "|", "|-"}:
            val, idx = _consume_block_scalar(yaml_lines, idx + 1, raw_val)
            metadata[key] = val
        elif raw_val == "":
            val, idx = _consume_nested_block(yaml_lines, idx + 1, warnings)
            metadata[key] = val
        else:
            metadata[key] = _parse_scalar(raw_val, warnings)
            idx += 1

    return metadata, body, warnings
