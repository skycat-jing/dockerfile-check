from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

@dataclass(frozen=True)
class Finding:
    line: int
    rule: str
    message: str

_SECRET_NAME = re.compile(r"(?i)(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|CREDENTIALS?)(?:$|_)")


def logical_lines(lines: Iterable[str]) -> list[tuple[int, str]]:
    """Join Dockerfile continuation lines, retaining the first physical line number."""
    result: list[tuple[int, str]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(lines, 1):
        text = raw.rstrip("\r\n")
        if not pending:
            start = number
        part = text.rstrip()
        continued = part.endswith("\\")
        pending += (part[:-1] if continued else part) + " "
        if not continued:
            result.append((start, pending.strip()))
            pending = ""
    if pending:
        result.append((start, pending.strip()))
    return result


def lint(lines: Iterable[str]) -> list[Finding]:
    findings: list[Finding] = []
    has_nonroot_user = False
    saw_from = False
    for number, line in logical_lines(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"(?i)^([A-Z]+)\s*(.*)$", stripped)
        if not match:
            continue
        instruction, argument = match.group(1).upper(), match.group(2).strip()
        if instruction == "FROM":
            saw_from = True
            first = next((p for p in argument.split() if not p.startswith("--")), "")
            if first.lower() == "scratch":
                continue
            image = first.rsplit("/", 1)[-1]
            if ":" not in image or image.endswith(":latest"):
                findings.append(Finding(number, "pinned-base-image", "Pin the base image to an explicit non-latest tag or digest."))
        elif instruction in {"ARG", "ENV"}:
            pairs = re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s)", argument)
            if instruction == "ENV" and "=" not in argument:
                tokens = argument.split()
                pairs = tokens[::2]
            for name in pairs:
                if _SECRET_NAME.search(name):
                    findings.append(Finding(number, "secret-in-build-arg", f"Do not define secret-like {instruction} name {name}; use a build secret or runtime secret store."))
        elif instruction == "ADD" and argument and not argument.startswith(("http://", "https://")):
            findings.append(Finding(number, "prefer-copy", "Use COPY for local files; reserve ADD for intentional URL or archive semantics."))
        elif instruction == "USER":
            user = argument.split()[0].lower() if argument else ""
            if user and user not in {"root", "0", "0:0", "root:root"}:
                has_nonroot_user = True
    if saw_from and not has_nonroot_user and not any(x.rule == "non-root-user" for x in findings):
        findings.append(Finding(0, "non-root-user", "No non-root USER instruction found; run the application as an unprivileged user."))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report common Dockerfile hardening opportunities.")
    parser.add_argument("path", nargs="?", default="Dockerfile")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        with Path(args.path).open(encoding="utf-8") as f:
            findings = lint(f)
    except (OSError, UnicodeError) as exc:
        print(f"dockerfile-check: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([asdict(x) for x in findings], indent=2))
    else:
        for item in findings:
            loc = str(item.line) if item.line else "file"
            print(f"{args.path}:{loc}: {item.rule}: {item.message}")
        print(f"{len(findings)} finding(s)")
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
