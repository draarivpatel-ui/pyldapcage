from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from pyldapcage import AUTH_POLICY, DIRECTORY_POLICY, LdapCageError, LdapPolicy, SEARCH_POLICY, STRICT_POLICY, create_policy, get_policy
from helpers import add_cases

ROOT = Path(__file__).resolve().parent.parent
ENV = dict(__import__("os").environ)
ENV["PYTHONPATH"] = str(ROOT / "src")


class PolicyBehavior(unittest.TestCase):
    def test_presets_are_distinct_and_named(self):
        self.assertEqual(STRICT_POLICY.name, "strict")
        self.assertEqual(AUTH_POLICY.name, "auth")
        self.assertEqual(SEARCH_POLICY.name, "search")
        self.assertEqual(DIRECTORY_POLICY.name, "directory")
        self.assertLess(AUTH_POLICY.max_depth, SEARCH_POLICY.max_depth)

    def test_get_policy_case_insensitive(self):
        self.assertIs(get_policy("AUTH"), AUTH_POLICY)
        self.assertIs(get_policy("Strict"), STRICT_POLICY)

    def test_direct_policy_defaults_and_override(self):
        policy = LdapPolicy(max_depth=3)
        self.assertEqual(policy.max_depth, 3)
        self.assertEqual(policy.name, "strict")

    def test_replace_returns_new_immutable_policy(self):
        changed = STRICT_POLICY.replace(max_depth=2)
        self.assertEqual(changed.max_depth, 2)
        self.assertEqual(STRICT_POLICY.max_depth, 8)
        self.assertIsNot(changed, STRICT_POLICY)

    def test_policy_immutability_object_setattr(self):
        with self.assertRaises(AttributeError):
            object.__setattr__(STRICT_POLICY, "max_depth", 99)
        with self.assertRaises(AttributeError):
            object.__setattr__(STRICT_POLICY, "injected", True)

    def test_policy_collections_are_copied(self):
        values = ["UserPassword"]
        policy = create_policy({"denied_attributes": values})
        values.append("uid")
        self.assertEqual(policy.denied_attributes, ("userpassword",))

    def test_numeric_oid_policy_canonicalization(self):
        policy = create_policy({"denied_matching_rules": ["01.02.840.113556.1.4.1941"]})
        self.assertIn("1.2.840.113556.1.4.1941", policy.denied_matching_rules)

    def test_unknown_preset_rejected(self):
        with self.assertRaises(LdapCageError):
            get_policy("missing")

    def test_policy_error_typed(self):
        with self.assertRaises(LdapCageError) as caught:
            create_policy({"unknown": True})
        self.assertEqual(caught.exception.code, "PYLDAPCAGE_POLICY_ERROR")


INVALID_POLICIES = [
    {"max_depth": 0},
    {"max_length": 0},
    {"max_findings": -1},
    {"max_findings": 1.5},
    {"max_findings": True},
    {"allow_ldapi": 1},
    {"allowed_attributes": "uid"},
    {"denied_attributes": None},
    {"allowed_attributes": ["bad attr"]},
    {"denied_matching_rules": ["3.1"]},
    {"base_dn": 1},
    {"name": ""},
    {"name": "bad\x1bname"},
]


class InvalidPolicyMatrix(unittest.TestCase):
    pass


def make_invalid_policy_case(case, index):
    def test(self):
        with self.assertRaises(LdapCageError):
            create_policy(case)
    return test


add_cases(InvalidPolicyMatrix, "invalid_policy", INVALID_POLICIES, make_invalid_policy_case)


def run_cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "pyldapcage"] + list(args),
        cwd=str(ROOT),
        env=ENV,
        input=stdin,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


class CliBehavior(unittest.TestCase):
    def test_audit_filter_safe_exit_zero_json(self):
        result = run_cli("audit-filter", "(uid=alice)", "--json")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["safe"])

    def test_audit_filter_unsafe_exit_one(self):
        result = run_cli("audit-filter", "(uid=*)", "--policy", "auth", "--json")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["safe"])

    def test_audit_dn_safe_exit_zero(self):
        result = run_cli("audit-dn", "uid=alice,dc=x")
        self.assertEqual(result.returncode, 0)
        self.assertIn("dn: safe", result.stdout)

    def test_audit_url_unsafe_exit_one(self):
        result = run_cli("audit-url", "ldap://127.0.0.1/dc=x", "--json")
        self.assertEqual(result.returncode, 1)

    def test_escape_filter_output(self):
        result = run_cli("escape-filter", "a*()\\")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "a\\2A\\28\\29\\5C")

    def test_escape_dn_output(self):
        result = run_cli("escape-dn", " Alice, Jr. ")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "\\ Alice\\, Jr.\\")

    def test_check_base_exit_zero_and_one(self):
        inside = run_cli("check-base", "uid=a,ou=users,dc=x", "ou=users,dc=x")
        outside = run_cli("check-base", "uid=a,ou=admins,dc=x", "ou=users,dc=x")
        self.assertEqual(inside.returncode, 0)
        self.assertEqual(outside.returncode, 1)

    def test_stdin_dash_input(self):
        result = run_cli("audit-filter", "-", "--json", stdin="(uid=alice)\n")
        self.assertEqual(result.returncode, 0)

    def test_unknown_policy_exit_two(self):
        result = run_cli("audit-filter", "(uid=a)", "--policy", "missing", "--json")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["error"]["code"], "PYLDAPCAGE_POLICY_ERROR")

    def test_cli_json_neutralizes_control_and_bidi(self):
        hostile = "ldaps://example.com/dc=x\u200e"
        result = run_cli("audit-url", hostile, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("\u200e", result.stdout)
        self.assertIn("\\u200E", result.stdout)

    def test_cli_plain_output_has_no_escape_control(self):
        hostile = "(cn=a\x1bb)"
        result = run_cli("audit-filter", hostile)
        self.assertNotIn("\x1b", result.stdout)
        self.assertNotIn("\x1b", result.stderr)

    def test_cli_stdin_is_bounded(self):
        result = run_cli("audit-url", "-", "--json", stdin="ldaps://example.com/dc=x" + "a" * 70000)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["error"]["code"], "PYLDAPCAGE_INPUT_TOO_LARGE")

    def test_cli_stdin_does_not_strip_hostile_whitespace(self):
        result = run_cli("audit-filter", "-", "--json", stdin="(uid=alice)  \n")
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["safe"])
        self.assertEqual(payload["findings"][0]["code"], "PYLDAPCAGE_FILTER_SYNTAX")

    def test_cli_json_neutralizes_format_and_line_separator_characters(self):
        for hostile, escaped in (("\u200b", "\\u200B"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
            result = run_cli("audit-url", "ldaps://example.com/dc=x" + hostile, "--json")
            self.assertNotIn(hostile, result.stdout)
            self.assertIn(escaped, result.stdout)


class RepoHygiene(unittest.TestCase):
    def tracked_files(self):
        return [path for path in ROOT.rglob("*") if path.is_file() and ".git" not in path.parts and "__pycache__" not in path.parts]

    def test_no_em_or_en_dashes(self):
        offenders = []
        for path in self.tracked_files():
            text = path.read_text(errors="ignore")
            if "\u2014" in text or "\u2013" in text:
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_local_user_paths_in_repo_files(self):
        offenders = []
        for path in self.tracked_files():
            if "/" + "Users/" in path.read_text(errors="ignore"):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertIn('dependencies = []', text)

    def test_pytyped_exists(self):
        self.assertTrue((ROOT / "src" / "pyldapcage" / "py.typed").exists())

    def test_publish_workflow_is_release_only(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text()
        self.assertIn("types: [published]", text)
        self.assertNotIn("workflow_dispatch", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)

    def test_ci_has_five_python_versions(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"' + version + '"', text)
        self.assertIn("ubuntu-24.04", text)

    def test_no_bytecode_or_build_outputs_tracked_in_worktree(self):
        if not (ROOT / ".git").exists():
            self.skipTest("tracked-file hygiene requires git metadata")
        tracked = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
        forbidden = []
        for relative in tracked:
            parts = relative.split("/")
            name = parts[-1]
            if name == "__pycache__" or name in ("build", "dist") or name.endswith((".pyc", ".pyo")) or name.endswith(".egg-info"):
                forbidden.append(relative)
        self.assertEqual(forbidden, [])

    def test_public_package_import_surface(self):
        import pyldapcage
        for name in ("escape_filter_value", "build_filter", "parse_filter", "audit_filter", "escape_dn_value", "build_dn", "parse_dn", "audit_dn", "is_dn_within_base", "audit_ldap_url"):
            self.assertTrue(callable(getattr(pyldapcage, name)))
