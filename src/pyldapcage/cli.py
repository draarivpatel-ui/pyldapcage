"""Command line interface for pyldapcage."""

from __future__ import annotations

import argparse
import json
import sys
from types import MappingProxyType
from typing import Any, Mapping, Optional, Sequence

from ._util import neutralize_terminal
from .dn import PARSER_INPUT_LIMIT as DN_INPUT_LIMIT, audit_dn, build_dn, escape_dn_value, is_dn_within_base
from .errors import INPUT_TOO_LARGE, INVALID_UTF8, LdapCageError
from .filter import PARSER_INPUT_LIMIT as FILTER_INPUT_LIMIT, audit_filter, escape_filter_value
from .policy import get_policy
from .types import ImmutableRecord
from .url import URL_PARSER_LIMIT, audit_ldap_url


def _read_input(value: str, limit: int) -> str:
    if value != "-":
        return value
    binary_stdin = getattr(sys.stdin, "buffer", None)
    if binary_stdin is not None:
        raw = binary_stdin.read(limit + 2)
        if binary_stdin.read(1):
            raise LdapCageError(INPUT_TOO_LARGE, "standard input exceeds the command input limit", {"limit": limit})
        try:
            data = raw.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise LdapCageError(INVALID_UTF8, "standard input is not valid UTF-8") from None
    else:
        data = sys.stdin.read(limit + 2)
        if sys.stdin.read(1):
            raise LdapCageError(INPUT_TOO_LARGE, "standard input exceeds the command input limit", {"limit": limit})
    if data.endswith("\r\n"):
        content = data[:-2]
    elif data.endswith("\n"):
        content = data[:-1]
    else:
        content = data
    if len(content) > limit:
        raise LdapCageError(INPUT_TOO_LARGE, "standard input exceeds the command input limit", {"limit": limit})
    return content


def _jsonable(value: Any) -> Any:
    if isinstance(value, ImmutableRecord):
        return {field: _jsonable(getattr(value, field)) for field in value._fields}
    if isinstance(value, Mapping):
        return {neutralize_terminal(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list, frozenset, set)):
        return [_jsonable(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, str):
        return neutralize_terminal(value)
    return value


def _print_json(value: Any) -> None:
    print(json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":")))


def _finding_suffix(finding: Any) -> str:
    pieces = []
    if finding.offset is not None:
        pieces.append("offset=" + str(finding.offset))
    if finding.attribute is not None:
        pieces.append("attribute=" + neutralize_terminal(finding.attribute))
    if finding.component is not None:
        pieces.append("component=" + neutralize_terminal(finding.component))
    return " [" + ", ".join(pieces) + "]" if pieces else ""


def _print_report(report: Any, kind: str) -> None:
    print(kind + ": " + ("safe" if report.safe else "unsafe"))
    print("policy: " + neutralize_terminal(report.policy))
    for finding in report.findings:
        print(neutralize_terminal(finding.severity) + " " + neutralize_terminal(finding.code) + " " + neutralize_terminal(finding.message) + _finding_suffix(finding))
    if report.stats.findings_capped:
        print("findings capped: suppressed=" + str(report.stats.suppressed_findings))


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", default="strict", help="policy preset: strict, auth, search, or directory")
    parser.add_argument("--json", action="store_true", help="write machine-readable JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pyldapcage", description="LDAP injection, DN, filter, and URL security firewall")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_filter_parser = subparsers.add_parser("audit-filter", help="audit an RFC 4515 search filter")
    audit_filter_parser.add_argument("filter", help="filter text, or - for standard input")
    _add_common(audit_filter_parser)

    audit_dn_parser = subparsers.add_parser("audit-dn", help="audit an RFC 4514 distinguished name")
    audit_dn_parser.add_argument("dn", help="distinguished name, or - for standard input")
    _add_common(audit_dn_parser)

    audit_url_parser = subparsers.add_parser("audit-url", help="audit an LDAP URL")
    audit_url_parser.add_argument("url", help="LDAP URL, or - for standard input")
    _add_common(audit_url_parser)

    escape_filter_parser = subparsers.add_parser("escape-filter", help="escape one RFC 4515 assertion value")
    escape_filter_parser.add_argument("value", help="value, or - for standard input")
    _add_common(escape_filter_parser)

    escape_dn_parser = subparsers.add_parser("escape-dn", help="escape one RFC 4514 DN value")
    escape_dn_parser.add_argument("value", help="value, or - for standard input")
    _add_common(escape_dn_parser)

    check_base_parser = subparsers.add_parser("check-base", help="check whether a DN is inside a base DN")
    check_base_parser.add_argument("dn", help="candidate distinguished name, or - for standard input")
    check_base_parser.add_argument("base_dn", help="base distinguished name")
    _add_common(check_base_parser)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        get_policy(args.policy)
        if args.command == "audit-filter":
            report = audit_filter(_read_input(args.filter, FILTER_INPUT_LIMIT), args.policy)
            if args.json:
                _print_json(report)
            else:
                _print_report(report, "filter")
            return 0 if report.safe else 1
        if args.command == "audit-dn":
            report = audit_dn(_read_input(args.dn, DN_INPUT_LIMIT), args.policy)
            if args.json:
                _print_json(report)
            else:
                _print_report(report, "dn")
            return 0 if report.safe else 1
        if args.command == "audit-url":
            report = audit_ldap_url(_read_input(args.url, URL_PARSER_LIMIT), args.policy)
            if args.json:
                _print_json(report)
            else:
                _print_report(report, "url")
            return 0 if report.safe else 1
        if args.command == "escape-filter":
            value = escape_filter_value(_read_input(args.value, FILTER_INPUT_LIMIT))
            if args.json:
                _print_json({"value": value})
            else:
                print(neutralize_terminal(value))
            return 0
        if args.command == "escape-dn":
            value = escape_dn_value(_read_input(args.value, DN_INPUT_LIMIT))
            if args.json:
                _print_json({"value": value})
            else:
                print(neutralize_terminal(value))
            return 0
        if args.command == "check-base":
            within = is_dn_within_base(_read_input(args.dn, DN_INPUT_LIMIT), args.base_dn)
            if args.json:
                _print_json({"within_base": within})
            else:
                print("within base: " + ("true" if within else "false"))
            return 0 if within else 1
        parser.error("unknown command")
        return 2
    except LdapCageError as error:
        payload = {"error": {"code": error.code, "reason": error.reason, "offset": error.offset, "detail": error.detail}}
        if args.json:
            _print_json(payload)
        else:
            print(neutralize_terminal(error.code) + ": " + neutralize_terminal(error.reason), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
