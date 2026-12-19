import argparse
import csv
import re
import sys
from pathlib import Path

TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
QUOTED = r'"(?:[^"\\\r\n]|\\[^\r\n])*"'
DIRECTIVE = re.compile(rf"\s*({TOKEN})(?:\s*=\s*({TOKEN}|{QUOTED}))?\s*(?:,|$)")
FIELDS = ["route", "sensitivity", "cache_control"]


def directives(header):
    result = {}
    position = 0
    while position < len(header):
        if not header[position:].strip():
            break
        if header[position:].lstrip().startswith(","):
            position = header.index(",", position) + 1
            continue
        match = DIRECTIVE.match(header, position)
        if not match:
            raise ValueError("malformed Cache-Control directive")
        name, value = match.groups()
        name = name.lower()
        if name in result:
            raise ValueError(f"duplicate directive: {name}")
        result[name] = value
        position = match.end()
    return result


def findings(policy):
    if "no-store" in policy and policy["no-store"] is None:
        if "must-understand" in policy and policy["must-understand"] is None:
            return [("warn", "must-understand can override no-store when a cache supports the status code")]
        if "public" in policy or "s-maxage" in policy:
            return [("warn", "no-store conflicts with shared-cache directives; simplify the policy")]
        return []
    if "private" in policy and policy["private"] is None:
        if "public" in policy or "s-maxage" in policy:
            return [("warn", "private conflicts with shared-cache directives; simplify the policy")]
        return []
    if "public" in policy and policy["public"] is None:
        return [("fail", "public permits shared caching of a private response")]
    if "s-maxage" in policy:
        age = policy["s-maxage"] or ""
        if re.fullmatch(r'(?:"[0-9]+"|[0-9]+)', age):
            return [("fail", "s-maxage permits shared storage; even zero only makes the response stale")]
        return [("warn", "s-maxage has no valid age; shared-cache restrictions are not explicit")]
    if not policy:
        return [("warn", "no Cache-Control; some responses can be cached heuristically")]
    if "private" in policy:
        return [("warn", "qualified private does not prohibit shared caching of the response body")]
    if "no-cache" in policy or "max-age" in policy:
        return [("warn", "freshness or revalidation controls do not prohibit shared storage")]
    return [("warn", "no unqualified private or no-store directive")]


def inventory(stream):
    reader = csv.reader(stream, strict=True)
    if next(reader, None) != FIELDS:
        raise ValueError("expected CSV header: " + ",".join(FIELDS))
    for row in reader:
        if len(row) != len(FIELDS):
            raise ValueError(f"line {reader.line_num}: expected three columns")
        route, sensitivity, header = (part.strip() for part in row)
        if (
            not route.startswith("/") or route.startswith("//")
            or "?" in route or "#" in route or not route.isascii()
            or not all(char.isprintable() and char != " " for char in route)
        ):
            raise ValueError(f"line {reader.line_num}: use a path template without query or fragment")
        if sensitivity not in {"private", "public"}:
            raise ValueError(f"line {reader.line_num}: sensitivity must be private or public")
        try:
            policy = directives(header)
        except ValueError as error:
            raise ValueError(f"line {reader.line_num}: {error}") from error
        yield route, sensitivity, policy


def main(argv=None):
    parser = argparse.ArgumentParser(description="Lint Cache-Control in a local route inventory.")
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--strict", action="store_true", help="also exit 1 on warnings")
    args = parser.parse_args(argv)
    try:
        with args.inventory.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(inventory(stream))
    except (OSError, ValueError, csv.Error) as error:
        print(f"cachepolicy: {error}", file=sys.stderr)
        return 2
    exit_code = 0
    count = 0
    for route, sensitivity, policy in rows:
        if sensitivity != "private":
            continue
        count += 1
        for level, message in findings(policy):
            print(f"{level} {route}: {message}")
            if level == "fail" or args.strict:
                exit_code = 1
    print(f"Checked {count} private route(s).")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
