"""Unit tests for list_external_shares.py — pure logic only, no Google API access."""

import os
import tempfile

import pytest

from list_external_shares import (
    _is_under_external_folder,
    get_external_permissions,
    is_external_permission,
    load_approved_file,
    sanitize_csv_value,
)

DOMAIN = "example.com"


# ── is_external_permission ──────────────────────────────────────────


class TestIsExternalPermission:
    def test_anyone_is_always_external(self):
        perm = {"type": "anyone"}
        assert is_external_permission(perm, DOMAIN) is True

    def test_same_domain_is_not_external(self):
        perm = {"type": "domain", "domain": "example.com"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_different_domain_is_external(self):
        perm = {"type": "domain", "domain": "other.com"}
        assert is_external_permission(perm, DOMAIN) is True

    def test_domain_comparison_is_case_insensitive(self):
        perm = {"type": "domain", "domain": "Example.COM"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_internal_user_is_not_external(self):
        perm = {"type": "user", "emailAddress": "alice@example.com"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_external_user_is_external(self):
        perm = {"type": "user", "emailAddress": "bob@other.com"}
        assert is_external_permission(perm, DOMAIN) is True

    def test_user_email_comparison_is_case_insensitive(self):
        perm = {"type": "user", "emailAddress": "Alice@EXAMPLE.COM"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_external_group_is_external(self):
        perm = {"type": "group", "emailAddress": "team@other.com"}
        assert is_external_permission(perm, DOMAIN) is True

    def test_internal_group_is_not_external(self):
        perm = {"type": "group", "emailAddress": "team@example.com"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_unknown_type_is_not_external(self):
        perm = {"type": "magic"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_missing_email_is_not_external(self):
        perm = {"type": "user"}
        assert is_external_permission(perm, DOMAIN) is False

    def test_empty_email_is_not_external(self):
        perm = {"type": "user", "emailAddress": ""}
        assert is_external_permission(perm, DOMAIN) is False

    # ── approved domains / emails ──

    def test_approved_domain_excludes_external_user(self):
        perm = {"type": "user", "emailAddress": "svc@gserviceaccount.com"}
        assert is_external_permission(
            perm, DOMAIN, approved_domains=["gserviceaccount.com"]
        ) is False

    def test_approved_domain_is_case_insensitive(self):
        perm = {"type": "user", "emailAddress": "Svc@GServiceAccount.COM"}
        assert is_external_permission(
            perm, DOMAIN, approved_domains=["gserviceaccount.com"]
        ) is False

    def test_approved_email_excludes_exact_match(self):
        perm = {"type": "user", "emailAddress": "partner@vendor.com"}
        assert is_external_permission(
            perm, DOMAIN, approved_emails={"partner@vendor.com"}
        ) is False

    def test_approved_email_does_not_match_different_address(self):
        perm = {"type": "user", "emailAddress": "other@vendor.com"}
        assert is_external_permission(
            perm, DOMAIN, approved_emails={"partner@vendor.com"}
        ) is True

    def test_approved_domain_does_not_affect_anyone_type(self):
        perm = {"type": "anyone"}
        assert is_external_permission(
            perm, DOMAIN, approved_domains=["gserviceaccount.com"]
        ) is True

    def test_no_approved_lists_flags_external(self):
        perm = {"type": "user", "emailAddress": "bob@other.com"}
        assert is_external_permission(perm, DOMAIN, None, None) is True


# ── get_external_permissions ────────────────────────────────────────


class TestGetExternalPermissions:
    def test_empty_list_returns_empty(self):
        assert get_external_permissions([], DOMAIN) == []

    def test_filters_to_external_only(self):
        perms = [
            {"type": "user", "emailAddress": "alice@example.com", "role": "reader"},
            {"type": "user", "emailAddress": "bob@other.com", "role": "writer"},
            {"type": "anyone", "role": "reader"},
        ]
        result = get_external_permissions(perms, DOMAIN)
        assert len(result) == 2
        assert result[0]["email"] == "bob@other.com"
        assert result[1]["anyone"] is True

    def test_output_dict_shape(self):
        perms = [{"type": "user", "emailAddress": "bob@other.com", "role": "writer"}]
        result = get_external_permissions(perms, DOMAIN)
        assert len(result) == 1
        r = result[0]
        assert set(r.keys()) == {"type", "role", "email", "domain", "anyone"}
        assert r["type"] == "user"
        assert r["role"] == "writer"
        assert r["email"] == "bob@other.com"
        assert r["anyone"] is False

    def test_approved_email_is_filtered_out(self):
        perms = [
            {"type": "user", "emailAddress": "svc@gserviceaccount.com", "role": "reader"},
            {"type": "user", "emailAddress": "bob@other.com", "role": "reader"},
        ]
        result = get_external_permissions(
            perms, DOMAIN, approved_domains=["gserviceaccount.com"]
        )
        assert len(result) == 1
        assert result[0]["email"] == "bob@other.com"

    def test_anyone_permission_detail(self):
        perms = [{"type": "anyone", "role": "reader"}]
        result = get_external_permissions(perms, DOMAIN)
        assert result[0]["anyone"] is True
        assert result[0]["role"] == "reader"


# ── _is_under_external_folder ──────────────────────────────────────


class TestIsUnderExternalFolder:
    def test_direct_parent_is_external(self):
        assert _is_under_external_folder(
            file_parents=["folder_a"],
            externally_shared_folder_ids={"folder_a"},
            folder_parents={},
        ) is True

    def test_grandparent_is_external(self):
        assert _is_under_external_folder(
            file_parents=["folder_b"],
            externally_shared_folder_ids={"folder_a"},
            folder_parents={"folder_b": ["folder_a"]},
        ) is True

    def test_no_ancestor_is_external(self):
        assert _is_under_external_folder(
            file_parents=["folder_b"],
            externally_shared_folder_ids={"folder_x"},
            folder_parents={"folder_b": ["folder_c"]},
        ) is False

    def test_empty_parents_returns_false(self):
        assert _is_under_external_folder(
            file_parents=[],
            externally_shared_folder_ids={"folder_a"},
            folder_parents={},
        ) is False

    def test_cycle_does_not_infinite_loop(self):
        # folder_a → folder_b → folder_a (cycle)
        assert _is_under_external_folder(
            file_parents=["folder_a"],
            externally_shared_folder_ids=set(),
            folder_parents={
                "folder_a": ["folder_b"],
                "folder_b": ["folder_a"],
            },
        ) is False

    def test_deep_ancestry(self):
        # file → d → c → b → a (external)
        assert _is_under_external_folder(
            file_parents=["d"],
            externally_shared_folder_ids={"a"},
            folder_parents={"d": ["c"], "c": ["b"], "b": ["a"]},
        ) is True


# ── sanitize_csv_value ─────────────────────────────────────────────


class TestSanitizeCsvValue:
    def test_normal_text_unchanged(self):
        assert sanitize_csv_value("hello") == "hello"

    def test_empty_string_unchanged(self):
        assert sanitize_csv_value("") == ""

    @pytest.mark.parametrize("char", ["=", "+", "-", "@", "\t", "\r"])
    def test_dangerous_prefix_gets_apostrophe(self, char):
        value = f"{char}SUM(A1)"
        assert sanitize_csv_value(value) == f"'{char}SUM(A1)"

    def test_safe_leading_character(self):
        assert sanitize_csv_value("Normal text") == "Normal text"
        assert sanitize_csv_value("123") == "123"


# ── load_approved_file ─────────────────────────────────────────────


class TestLoadApprovedFile:
    def _write_temp(self, content: str) -> str:
        """Write content to a temp file, return its path."""
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w") as f:
            f.write(content)
        return path

    def test_domain_entries(self):
        path = self._write_temp("@example.com\n@other.org\n")
        try:
            domains, emails = load_approved_file(path)
            assert domains == ["example.com", "other.org"]
            assert emails == set()
        finally:
            os.unlink(path)

    def test_email_entries(self):
        path = self._write_temp("alice@example.com\nbob@other.com\n")
        try:
            domains, emails = load_approved_file(path)
            assert domains == []
            assert emails == {"alice@example.com", "bob@other.com"}
        finally:
            os.unlink(path)

    def test_comments_and_blank_lines_skipped(self):
        path = self._write_temp("# Comment\n\n@example.com\n  \n# Another\n")
        try:
            domains, emails = load_approved_file(path)
            assert domains == ["example.com"]
            assert emails == set()
        finally:
            os.unlink(path)

    def test_wildcard_domain_pattern(self):
        path = self._write_temp("*.sub.example.com\n*@vendor.com\n")
        try:
            domains, emails = load_approved_file(path)
            assert "sub.example.com" in domains
            assert "vendor.com" in domains
        finally:
            os.unlink(path)

    def test_entries_are_lowercased(self):
        path = self._write_temp("@EXAMPLE.COM\nAlice@Other.COM\n")
        try:
            domains, emails = load_approved_file(path)
            assert domains == ["example.com"]
            assert "alice@other.com" in emails
        finally:
            os.unlink(path)

    def test_nonexistent_file_raises(self):
        with pytest.raises(FileNotFoundError):
            load_approved_file("/no/such/file.txt")

    def test_mixed_entries(self):
        path = self._write_temp(
            "# My approved list\n"
            "@gserviceaccount.com\n"
            "partner@vendor.com\n"
            "@subsidiary.org\n"
        )
        try:
            domains, emails = load_approved_file(path)
            assert domains == ["gserviceaccount.com", "subsidiary.org"]
            assert emails == {"partner@vendor.com"}
        finally:
            os.unlink(path)
