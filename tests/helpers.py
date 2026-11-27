"""Shared deterministic unittest case generation helpers."""

from __future__ import annotations


def add_cases(cls, prefix, cases, factory):
    """Attach one independently numbered test method per deterministic case."""
    for index, case in enumerate(cases):
        method_name = "test_%s_%03d" % (prefix, index)
        if hasattr(cls, method_name):
            raise AssertionError("duplicate generated test name " + method_name)
        setattr(cls, method_name, factory(case, index))
    return cls


def codes(report):
    return [finding.code for finding in report.findings]


def has_code(report, code):
    return code in codes(report)
