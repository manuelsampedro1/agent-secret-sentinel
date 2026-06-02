from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


ALLOW_MARKER = "sentinel: allow-secret-example"
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


PATTERNS: list[tuple[str, str, str]] = [
    ("high", "Private key block", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ("high", "OpenAI API key pattern", r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ("high", "GitHub token pattern", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    ("high", "Slack token pattern", r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    ("high", "Stripe key pattern", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
    ("high", "AWS access key pattern", r"\bAKIA[0-9A-Z]{16}\b"),
    ("medium", "Generic secret assignment", r"(?i)\b[A-Za-z0-9_-]*(api[_-]?key|secret|token|password|passwd|credential)[A-Za-z0-9_-]*\b\s*[:=]\s*[\"']?[A-Za-z0-9_./+=:@-]{12,}"),
]


@dataclass(frozen=True)
class Finding:
    confidence: str
    path: str
    line: int
    reason: str
    preview: str


@dataclass(frozen=True)
class ScanResult:
    status: str
    findings: list[Finding]


def read_diff(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def clean_diff_path(path: str) -> str:
    path = path.strip()
    if path.startswith("a/") or path.startswith("b/"):
        return path[2:]
    return path


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = {char: value.count(char) for char in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in frequencies.values())


def candidate_tokens(line: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9_./+=:@-]{24,}", line)


def preview(line: str) -> str:
    stripped = line.strip()
    if len(stripped) <= 100:
        return stripped
    return stripped[:97] + "..."


def scan_added_line(path: str, line_number: int, line: str) -> list[Finding]:
    if ALLOW_MARKER in line:
        return []

    findings: list[Finding] = []
    content = line[1:] if line.startswith("+") else line

    for confidence, reason, pattern in PATTERNS:
        if re.search(pattern, content):
            findings.append(Finding(confidence, path, line_number, reason, preview(content)))

    for token in candidate_tokens(content):
        if shannon_entropy(token) >= 4.2 and re.search(r"[A-Za-z]", token) and re.search(r"\d", token):
            findings.append(Finding("medium", path, line_number, "High-entropy added value", preview(content)))
            break

    return dedupe_findings(findings)


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.reason, finding.path, finding.line)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def scan_diff(diff_text: str, min_confidence: str = "low") -> ScanResult:
    current_path = "<stdin>"
    new_line_number = 0
    findings: list[Finding] = []
    threshold = CONFIDENCE_ORDER[min_confidence]

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            current_path = clean_diff_path(raw_line[4:])
            continue
        if raw_line.startswith("@@"):
            match = re.search(r"\+(\d+)", raw_line)
            new_line_number = int(match.group(1)) - 1 if match else 0
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            new_line_number += 1
            for finding in scan_added_line(current_path, new_line_number, raw_line):
                if CONFIDENCE_ORDER[finding.confidence] >= threshold:
                    findings.append(finding)
            continue
        if raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        if raw_line and not raw_line.startswith("\\"):
            new_line_number += 1

    status = "fail" if findings else "pass"
    return ScanResult(status, findings)


def render_text(path: str, result: ScanResult) -> str:
    lines = [
        f"Agent Secret Sentinel: {path}",
        f"Status: {result.status}",
        f"Findings: {len(result.findings)}",
        "",
    ]

    if not result.findings:
        lines.append("No likely secrets found in added lines.")
        return "\n".join(lines)

    for finding in result.findings:
        lines.append(f"- {finding.confidence} {finding.path}:{finding.line} {finding.reason}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-secret-sentinel")
    parser.add_argument("diff", help="Path to unified diff, or '-' to read from stdin.")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    diff_text = read_diff(args.diff)

    if not diff_text.strip():
        print("No diff content provided.", file=sys.stderr)
        return 2

    result = scan_diff(diff_text, args.min_confidence)
    if args.format == "json":
        print(json.dumps(asdict(result), indent=2))
    else:
        print(render_text(args.diff, result))

    return 1 if result.status == "fail" else 0
