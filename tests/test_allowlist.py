"""Tests for allow-list resolution."""

import logging
import tempfile
from pathlib import Path

from zeppelin.allowlist import ALLOW_NOT_AN_ARRAY, apply_allow_list, entry_covers
from zeppelin.models import AllowSource, Category, Finding, Severity


def _make_finding(**kwargs):
    defaults = dict(
        rule_id="bsn",
        category=Category.PII,
        severity=Severity.HIGH,
        confidence=0.95,
        file_path="src/app.py",
        line_number=10,
        match="123456782",
        plugin="regex_pii",
    )
    defaults.update(kwargs)
    return Finding(**defaults)


class TestZeppelinAllowFile:
    def test_matching_entry_allows_finding(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        entry in same directory allows finding"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Test fixture with fake BSN"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Test fixture with fake BSN"

    def test_non_matching_rule_id_not_allowed(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        entry does not match different rule identifier"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "ssn"\nmatch = "123456782"\nreason = "Wrong rule"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_non_matching_match_not_allowed(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        entry does not match different matched value"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "999999999"\nreason = "Different value"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_root_level_allow_file_applies_to_subdirs(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        root-level entry applies to deeply nested finding"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Global allow"\n'
            )
            findings = [_make_finding(file_path="src/deep/nested/file.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            # Reason must survive the entry_covers refactor, not just the boolean.
            assert findings[0].allow_reason == "Global allow"

    def test_entry_without_reason_is_skipped(self):
        """SPEC pipeline-allow-list/mandatory-justification:
        file entry without reason is skipped"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_multiple_entries(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        second entry in multi-entry file matches"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "email"\nmatch = "test@example.com"\n'
                'reason = "Test email"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Test BSN"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Test BSN"

    def test_no_allow_files_changes_nothing(self):
        """SPEC pipeline-allow-list/directory-scoped-files: no allow files present"""
        with tempfile.TemporaryDirectory() as tmp:
            findings = [_make_finding()]
            apply_allow_list(findings, Path(tmp))
            assert findings[0].allowed is False

    def test_multiline_match_allows_finding_with_same_content(self):
        """SPEC pipeline-allow-list/directory-scoped-files: multiline match value"""
        # The TOML file stores the value with \\n (as _escape_toml_string produces).
        # tomllib parses that back to a real newline character.
        # apply_allow_list must then match against the finding's match field correctly.
        multiline_match = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                "[[allow]]\n"
                'rule_id = "hardcoded-secret"\n'
                'match = "-----BEGIN FAKE KEY-----\\nTESTDATA123456\\n-----END FAKE KEY-----"\n'
                'reason = "PEM key in test fixture — not a real key"\n'
            )
            findings = [
                _make_finding(
                    rule_id="hardcoded-secret",
                    match=multiline_match,
                    file_path="certs/fake.pem",
                )
            ]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "PEM key in test fixture — not a real key"

    def test_malformed_allow_file_is_skipped(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        malformed file is skipped with error reported"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            allow_file = root / "src" / ".zeppelin-allow"
            allow_file.write_text("this is not valid TOML {{{")
            findings = [_make_finding()]
            _, errors = apply_allow_list(findings, root)
            assert findings[0].allowed is False
            # The caller needs the file path and message, not just a skip.
            assert len(errors) == 1
            err_path, err_message = errors[0]
            assert err_path == allow_file
            assert err_message


class TestMalformedAllowSection:
    """`allow` present but not shaped as an array of tables.

    Distinct from TestZeppelinAllowFile's malformed-TOML case: this content
    parses fine, it just has the wrong shape. Previously `entry_validity_error`
    assumed every array member was a dict and crashed with
    `AttributeError: 'str' object has no attribute 'get'` out of
    `apply_allow_list` -- on the scan path, not just `zeppelin clean`.
    """

    def test_table_form_is_skipped_via_the_parse_error_channel(self):
        """`[allow]` (a table) instead of `[[allow]]` (an array of tables)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"
            allow_file.write_text('[allow]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "x"\n')
            findings = [_make_finding()]

            findings, errors = apply_allow_list(findings, root)

            assert findings[0].allowed is False
            assert len(errors) == 1
            err_path, err_message = errors[0]
            assert err_path == allow_file
            assert err_message == ALLOW_NOT_AN_ARRAY

    def test_scalar_string_form_is_skipped_via_the_parse_error_channel(self):
        """`allow = "bsn"` -- a bare string, not even a table."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"
            allow_file.write_text('allow = "bsn"\n')
            findings = [_make_finding()]

            findings, errors = apply_allow_list(findings, root)

            assert findings[0].allowed is False
            assert len(errors) == 1
            err_path, err_message = errors[0]
            assert err_path == allow_file
            assert err_message == ALLOW_NOT_AN_ARRAY

    def test_non_dict_member_in_a_proper_array_is_skipped_not_crashed(self, caplog):
        """`allow` IS a list (passes the array check), but one of its members
        is a bare string rather than a table -- entry_validity_error must not
        assume every array element is a dict.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"
            allow_file.write_text(
                "allow = [\n"
                '    { rule_id = "bsn", match = "123456782", reason = "ok" },\n'
                '    "oops",\n'
                "]\n"
            )
            findings = [_make_finding()]

            with caplog.at_level(logging.WARNING, logger="zeppelin.allowlist"):
                findings, errors = apply_allow_list(findings, root)

            # The array itself is fine -- no top-level parse error -- and the
            # one valid member still suppresses its finding.
            assert errors == []
            assert findings[0].allowed is True
            assert any("not a table" in r.getMessage() for r in caplog.records)

    def test_apply_allow_list_returns_normally_and_suppresses_nothing(self):
        """The sharpest assertion: apply_allow_list must return, not raise,
        and a malformed allow section must never suppress the finding it
        would otherwise have covered.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text('allow = "bsn"\n')
            findings = [_make_finding()]

            findings, _errors = apply_allow_list(findings, root)

            assert findings[0].allowed is False
            assert findings[0].allow_reason is None


class TestPathScoping:
    def test_file_scoped_entry_matches_exact_file(self):
        """SPEC pipeline-allow-list/path-scoping: entry scoped to specific file"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Config file exception"\npath = "src/config.py"\n'
            )
            findings = [_make_finding(file_path="src/config.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Config file exception"

    def test_file_scoped_entry_does_not_match_other_files(self):
        """SPEC pipeline-allow-list/path-scoping: file-scoped entry does not match other files"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Config file exception"\npath = "src/config.py"\n'
            )
            findings = [_make_finding(file_path="src/other.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_directory_scoped_entry_matches_subdirectory(self):
        """SPEC pipeline-allow-list/path-scoping:
        directory-scoped entry matches finding in subdirectory"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Test data directory"\npath = "src/"\n'
            )
            findings = [_make_finding(file_path="src/deep/file.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True

    def test_directory_scoped_entry_does_not_match_outside(self):
        """SPEC pipeline-allow-list/path-scoping:
        directory-scoped entry does not match outside directory"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Test data directory"\npath = "src/"\n'
            )
            findings = [_make_finding(file_path="lib/file.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False


class TestInlineComments:
    def test_python_hash_comment(self):
        """SPEC pipeline-allow-list/inline-comments: hash comment on same line"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'bsn = "123456782"  # zeppelin: allow(bsn, reason="test fixture")\n'
            )
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "test fixture"

    def test_double_slash_comment(self):
        """SPEC pipeline-allow-list/inline-comments: C-style comment on same line"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.js").write_text(
                '// zeppelin: allow(bsn, reason="js test fixture")\nconst bsn = "123456782";\n'
            )
            findings = [_make_finding(file_path="config.js", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True

    def test_html_comment(self):
        """SPEC pipeline-allow-list/inline-comments: HTML comment"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "doc.md").write_text('<!-- zeppelin: allow(bsn, reason="docs example") -->\n')
            findings = [_make_finding(file_path="doc.md", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True

    def test_wrong_rule_id_in_comment_not_allowed(self):
        """SPEC pipeline-allow-list/inline-comments: wrong rule identifier in inline comment"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'bsn = "123456782"  # zeppelin: allow(ssn, reason="wrong rule")\n'
            )
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_no_line_number_skips_inline_check(self):
        """SPEC pipeline-allow-list/inline-comments: finding without line number"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('# zeppelin: allow(bsn, reason="test")\n')
            findings = [_make_finding(file_path="app.py", line_number=None)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_inline_allow_on_line_above(self):
        """SPEC pipeline-allow-list/inline-comments: comment on line above matches finding below"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                '# zeppelin: allow(private-ip, reason="VPC CIDR, dev only")\n'
                'cidr_block = "10.0.0.0/16"\n'
            )
            f = _make_finding(
                rule_id="private-ip", file_path="main.tf", line_number=2, match="10.0.0.0/16"
            )
            apply_allow_list([f], root)
            assert f.allowed is True
            assert f.allow_reason == "VPC CIDR, dev only"

    def test_inline_allow_wrong_rule_on_line_above_not_matched(self):
        """SPEC pipeline-allow-list/inline-comments: comment on line above with wrong rule"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                '# zeppelin: allow(some-other-rule, reason="wrong rule")\n'
                'cidr_block = "10.0.0.0/16"\n'
            )
            f = _make_finding(
                rule_id="private-ip", file_path="main.tf", line_number=2, match="10.0.0.0/16"
            )
            apply_allow_list([f], root)
            assert f.allowed is False

    def test_inline_comment_without_reason_uses_default(self):
        """SPEC pipeline-allow-list/mandatory-justification:
        inline comment without reason uses default"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('bsn = "123456782"  # zeppelin: allow(bsn)\n')
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "inline allow (no reason given)"

    def test_inline_allow_on_line_above_at_first_line_does_not_crash(self):
        """SPEC pipeline-allow-list/inline-comments: finding on line 1 with no line above"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('bsn = "123456782"\n')
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_allow_file_takes_precedence_over_inline(self):
        """SPEC pipeline-allow-list/source-attribution:
        file-based match takes precedence over inline"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "from allow file"\n'
            )
            (root / "app.py").write_text('# zeppelin: allow(bsn, reason="from inline")\n')
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "from allow file"


class TestAllowSource:
    """allow_source is set correctly during allow-list resolution."""

    def test_file_based_allow_sets_source_file(self):
        """SPEC pipeline-allow-list/source-attribution: file-based match records FILE source"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Test fixture"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root)
            assert findings[0].allow_source == AllowSource.FILE

    def test_inline_allow_sets_source_inline(self):
        """SPEC pipeline-allow-list/source-attribution: inline match records INLINE source"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'bsn = "123456782"  # zeppelin: allow(bsn, reason="test fixture")\n'
            )
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allow_source == AllowSource.INLINE

    def test_non_allowed_finding_has_none_source(self):
        """SPEC pipeline-allow-list/source-attribution: no match leaves source unset"""
        with tempfile.TemporaryDirectory() as tmp:
            findings = [_make_finding()]
            apply_allow_list(findings, Path(tmp))
            assert findings[0].allow_source is None

    def test_file_takes_precedence_sets_source_file(self):
        """SPEC pipeline-allow-list/source-attribution:
        file-based match takes precedence over inline"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "from file"\n'
            )
            (root / "app.py").write_text('# zeppelin: allow(bsn, reason="from inline")\n')
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root)
            assert findings[0].allow_source == AllowSource.FILE


class TestOrgAllowList:
    """Org-level .zeppelin-allow unioning with repo-level entries."""

    def test_org_entry_suppresses_finding(self):
        """SPEC pipeline-allow-list/org-allow-list:
        org allow entry suppresses repo finding"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Org-wide"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Org-wide"
            assert findings[0].allow_source == AllowSource.ORG_FILE

    def test_union_of_org_and_repo_entries(self):
        """SPEC pipeline-allow-list/org-allow-list:
        org and repo entries both apply"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\nreason = "Org"\n'
            )
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Repo"\n'
            )
            findings = [
                _make_finding(),
                _make_finding(
                    rule_id="aws-account-id",
                    match="123456789012",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root, org_config_dir=org)
            # Repo-matched finding
            assert findings[0].allowed is True
            assert findings[0].allow_source == AllowSource.FILE
            assert findings[0].allow_reason == "Repo"
            # Org-matched finding
            assert findings[1].allowed is True
            assert findings[1].allow_source == AllowSource.ORG_FILE
            assert findings[1].allow_reason == "Org"

    def test_org_path_scope_resolves_against_repo_root(self):
        """SPEC pipeline-allow-list/org-allow-list:
        org entry with path scoping resolves against repo root"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            # The org directory is literally named differently — no "src/" lives inside it.
            # The path scope must still resolve against the scanned repo's layout.
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\n'
                'match = "123456782"\n'
                'path = "src/"\n'
                'reason = "Org scoped to src/"\n'
            )
            findings = [_make_finding(file_path="src/app.py")]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is True
            assert findings[0].allow_source == AllowSource.ORG_FILE

    def test_org_path_scope_does_not_match_outside_scope(self):
        """SPEC pipeline-allow-list/org-allow-list:
        org entry does not match outside scoped path"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\n'
                'match = "123456782"\n'
                'path = "src/"\n'
                'reason = "Org scoped to src/"\n'
            )
            findings = [_make_finding(file_path="lib/app.py")]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is False
            assert findings[0].allow_source is None

    def test_no_org_config_skips_org_loading(self):
        """SPEC pipeline-allow-list/org-allow-list:
        no org config means no org allow entries"""
        with tempfile.TemporaryDirectory() as repo_tmp:
            root = Path(repo_tmp)
            findings = [_make_finding()]
            apply_allow_list(findings, root)  # no org_config_dir
            assert findings[0].allowed is False
            assert findings[0].allow_source is None

    def test_org_takes_precedence_over_repo(self):
        """SPEC pipeline-allow-list/source-attribution:
        org match takes precedence over repo match"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Org"\n'
            )
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Repo"\n'
            )
            findings = [_make_finding()]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is True
            assert findings[0].allow_source == AllowSource.ORG_FILE
            assert findings[0].allow_reason == "Org"

    def test_org_takes_precedence_over_inline(self):
        """Org file match should beat inline match (file sources precede inline)."""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Org"\n'
            )
            (root / "app.py").write_text(
                'bsn = "123456782"  # zeppelin: allow(bsn, reason="from inline")\n'
            )
            findings = [_make_finding(file_path="app.py", line_number=1)]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allow_source == AllowSource.ORG_FILE
            assert findings[0].allow_reason == "Org"

    def test_missing_org_allow_file_is_noop(self):
        """Org config dir with no .zeppelin-allow behaves like no org config."""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)  # empty dir
            findings = [_make_finding()]
            _, errors = apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is False
            assert errors == []

    def test_org_allow_parse_error_propagates(self):
        """Invalid TOML in org allow file is reported via the errors list."""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (org / ".zeppelin-allow").write_text("this is = not [valid toml")
            findings = [_make_finding()]
            _, errors = apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is False
            assert len(errors) == 1
            err_path, _ = errors[0]
            assert err_path.name == ".zeppelin-allow"
            assert str(org) in str(err_path)


class TestWildcardEntries:
    """Rule-scoped wildcard entries: omitted `match` means 'any value for this rule'
    within the entry's path scope."""

    def test_wildcard_entry_scoped_to_file_matches_any_value(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        wildcard entry scoped to a file matches any value for the rule"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "terraform" / "dev").mkdir(parents=True)
            (root / "terraform" / "prod").mkdir(parents=True)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "Known infrastructure IPs"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
                _make_finding(
                    rule_id="public-ip",
                    match="198.51.100.7",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.99",
                    file_path="terraform/prod/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Known infrastructure IPs"
            assert findings[1].allowed is True
            assert findings[1].allow_reason == "Known infrastructure IPs"
            assert findings[2].allowed is False

    def test_wildcard_entry_scoped_to_directory_matches_subtree(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        wildcard entry scoped to a directory matches any value for the rule"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests" / "fixtures" / "data").mkdir(parents=True)
            (root / "src").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\n'
                'path = "tests/fixtures/"\n'
                'reason = "Synthetic test fixtures"\n'
            )
            findings = [
                _make_finding(
                    match="111111110",
                    file_path="tests/fixtures/one.py",
                ),
                _make_finding(
                    match="222222224",
                    file_path="tests/fixtures/two.py",
                ),
                _make_finding(
                    match="333333336",
                    file_path="tests/fixtures/data/batch.csv",
                ),
                _make_finding(match="444444448", file_path="src/app.py"),
            ]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Synthetic test fixtures"
            assert findings[1].allowed is True
            assert findings[1].allow_reason == "Synthetic test fixtures"
            assert findings[2].allowed is True
            assert findings[2].allow_reason == "Synthetic test fixtures"
            assert findings[3].allowed is False

    def test_wildcard_entry_without_path_is_skipped_with_warning(self, caplog):
        """SPEC pipeline-allow-list/directory-scoped-files:
        entry with neither match nor path is skipped with warning"""
        import logging

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\nreason = "too broad"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="src/config.py",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            with caplog.at_level(logging.WARNING, logger="zeppelin.allowlist"):
                apply_allow_list(findings, root)
            assert findings[0].allowed is False
            matching = [
                r
                for r in caplog.records
                if "public-ip" in r.getMessage() and "neither match nor path" in r.getMessage()
            ]
            assert len(matching) == 1

    def test_exact_and_wildcard_entries_coexist(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        exact-match and wildcard entries coexist"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "terraform" / "dev").mkdir(parents=True)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'match = "203.0.113.5"\nreason = "specific"\n'
                "[[allow]]\n"
                'rule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "generic"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.9",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[1].allowed is True
            # First-match-wins: exact entry appears first, so specific finding gets "specific"
            assert findings[0].allow_reason == "specific"
            # Wildcard appears second, so the non-exact finding gets "generic"
            assert findings[1].allow_reason == "generic"

    def test_first_match_wins_when_wildcard_precedes_exact(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        first-match-wins is the precedence rule, NOT exact-beats-wildcard.
        When a wildcard entry appears before an exact-match entry, the wildcard's
        reason wins for findings that would also match the exact entry."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "terraform" / "dev").mkdir(parents=True)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "generic"\n'
                "[[allow]]\n"
                'rule_id = "public-ip"\n'
                'match = "203.0.113.5"\nreason = "specific"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "generic"

    def test_org_level_wildcard_suppresses_repo_finding(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        org-level wildcard with path scope suppresses a repo finding
        and sets AllowSource.ORG_FILE"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (root / "terraform" / "dev").mkdir(parents=True)
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "Org-approved infrastructure IPs"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is True
            assert findings[0].allow_source == AllowSource.ORG_FILE
            assert findings[0].allow_reason == "Org-approved infrastructure IPs"

    def test_wildcard_path_without_trailing_slash_does_not_match_directory(self):
        """A common footgun: `path = "tests"` (no trailing slash) is treated as a
        FILE scope, not a directory scope. A finding at `tests/one.py` does NOT
        match an entry with `path = "tests"` — the entry would only match a file
        literally named `tests`. Users must write `path = "tests/"` for directory
        wildcards. Locks in current behavior until a load-time diagnostic lands
        (see follow-up issue on wildcard usability)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\npath = "tests"\nreason = "typo"\n'
            )
            findings = [_make_finding(file_path="tests/one.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_wildcard_path_slash_does_not_collapse_to_repo_wide(self):
        """`path = "/"` must NOT behave as "whole repo". Relative finding paths
        never start with `/`, so the entry matches nothing. Pins the safety
        property so a future "helpful" normalization of `"/"` cannot silently
        widen allow-lists."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\npath = "/"\nreason = "accidental root"\n'
            )
            findings = [_make_finding(file_path="src/app.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_wildcard_path_dot_does_not_collapse_to_repo_wide(self):
        """`path = "."` is a file-scope match against a file literally named `.`,
        which does not exist. Pins the safety property against a future
        normalization that would treat `.` as repo root."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\npath = "."\nreason = "accidental root"\n'
            )
            findings = [_make_finding(file_path="src/app.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_wildcard_explicit_empty_match_equivalent_to_omitted(self):
        """The spec treats `match = ""` and an omitted `match` as equivalent.
        Locks this so a future refactor cannot drift the two apart."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = ""\npath = "tests/"\nreason = "fixtures"\n'
            )
            findings = [_make_finding(file_path="tests/x.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True

    def test_wildcard_directory_scope_prefix_collision(self):
        """`path = "src/"` must not accidentally match `src_old/app.py`. The
        startswith check includes the trailing slash, which prevents this today."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src_old").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\npath = "src/"\nreason = "src only"\n'
            )
            findings = [_make_finding(file_path="src_old/app.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is False

    def test_org_wildcard_beats_repo_wildcard(self):
        """SPEC pipeline-allow-list/directory-scoped-files:
        when both layers match via wildcards, org precedence still wins"""
        with tempfile.TemporaryDirectory() as repo_tmp, tempfile.TemporaryDirectory() as org_tmp:
            root = Path(repo_tmp)
            org = Path(org_tmp)
            (root / "terraform" / "dev").mkdir(parents=True)
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "repo wildcard"\n'
            )
            (org / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "public-ip"\n'
                'path = "terraform/dev/main.tf"\n'
                'reason = "org wildcard"\n'
            )
            findings = [
                _make_finding(
                    rule_id="public-ip",
                    match="203.0.113.5",
                    file_path="terraform/dev/main.tf",
                    category=Category.INFRASTRUCTURE,
                ),
            ]
            apply_allow_list(findings, root, org_config_dir=org)
            assert findings[0].allowed is True
            assert findings[0].allow_source == AllowSource.ORG_FILE
            assert findings[0].allow_reason == "org wildcard"


class TestEntryCovers:
    """Direct tests for entry_covers, the single coverage authority.

    SPEC pipeline-allow-list/entry-coverage
    """

    def test_wildcard_covers_any_value_within_path_scope(self):
        """A naive implementation that treats an absent/empty `match` as
        "never matches" (requiring `match` to always be present) would return
        False here."""
        entry = {"rule_id": "public-ip", "path": "terraform/", "reason": "known IPs"}
        finding = _make_finding(
            rule_id="public-ip", match="203.0.113.7", file_path="terraform/main.tf"
        )
        assert entry_covers(entry, finding) is True

    def test_wildcard_does_not_cover_outside_path_scope(self):
        """The same wildcard entry does not cover a finding outside terraform/.

        A naive implementation that treats an empty `match` as "matches
        unconditionally" (skipping the path check for wildcards) would return
        True here."""
        entry = {"rule_id": "public-ip", "path": "terraform/", "reason": "known IPs"}
        finding = _make_finding(rule_id="public-ip", match="203.0.113.7", file_path="src/app.py")
        assert entry_covers(entry, finding) is False

    def test_exact_match_entry_covers_only_its_value(self):
        """An exact-match entry does not cover a finding with a different value."""
        entry = {"rule_id": "bsn", "match": "123456782", "reason": "fixture"}
        finding = _make_finding(match="999999999")
        assert entry_covers(entry, finding) is False

    def test_exact_match_is_not_substring_containment(self):
        """Matching is exact equality, not substring containment.

        A naive implementation using `entry["match"] in finding.match` would
        incorrectly cover this finding, since the entry's value is a prefix
        of the finding's."""
        entry = {"rule_id": "bsn", "match": "1234567", "reason": "fixture"}
        finding = _make_finding(match="123456782")
        assert entry_covers(entry, finding) is False

    def test_entry_does_not_cover_different_rule(self):
        """An entry only covers findings whose rule_id matches.

        A naive implementation that matches on `match` value alone, ignoring
        `rule_id`, would incorrectly cover this finding."""
        entry = {"rule_id": "ssn", "match": "123456782", "reason": "fixture"}
        finding = _make_finding(rule_id="bsn", match="123456782")
        assert entry_covers(entry, finding) is False

    def test_allow_file_directory_constrains_repo_level_entry(self):
        """An entry loaded from src/.zeppelin-allow does not cover a finding
        outside src/, even though rule_id and match agree.

        A naive implementation that ignores the `allow_dir` parameter
        entirely would incorrectly cover this finding."""
        entry = {"rule_id": "bsn", "match": "123456782", "reason": "fixture"}
        finding = _make_finding(match="123456782", file_path="tests/fixtures/data.csv")
        assert entry_covers(entry, finding, allow_dir=Path("src")) is False

    def test_root_level_allow_file_imposes_no_directory_constraint(self):
        """A root-level .zeppelin-allow (allow_dir == '.') constrains nothing.

        A naive implementation that special-cases only `allow_dir is None`
        and otherwise does a raw string-prefix check (e.g.
        `file_path.startswith(str(allow_dir))`) would fail here, since
        "src/deep/nested/file.py" does not start with the string "."."""
        entry = {"rule_id": "bsn", "match": "123456782", "reason": "fixture"}
        finding = _make_finding(match="123456782", file_path="src/deep/nested/file.py")
        assert entry_covers(entry, finding, allow_dir=Path(".")) is True

    def test_coverage_independent_of_which_entry_wins_resolution(self):
        """Two entries in different allow files both cover the same finding;
        only the resolution-order winner supplies the reported reason.

        A naive implementation that conflates "covers" with "is the one that
        wins" would report only one of the two entries as covering."""
        root_entry = {"rule_id": "bsn", "match": "123456782", "reason": "root reason"}
        sub_entry = {"rule_id": "bsn", "match": "123456782", "reason": "sub reason"}
        finding = _make_finding(match="123456782", file_path="sub/file.py")

        assert entry_covers(root_entry, finding, allow_dir=Path(".")) is True
        assert entry_covers(sub_entry, finding, allow_dir=Path("sub")) is True

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "root reason"\n'
            )
            (root / "sub" / ".zeppelin-allow").write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "sub reason"\n'
            )
            findings = [_make_finding(match="123456782", file_path="sub/file.py")]
            apply_allow_list(findings, root)
            assert findings[0].allowed is True
            # Root file sorts first — it must supply the reason even though
            # the sub-directory entry covers the finding too.
            assert findings[0].allow_reason == "root reason"

    def test_org_entry_path_scope_resolves_against_repo_root(self):
        """An org-level entry has no allow-file directory constraint, and its
        `path` scope resolves against the scanned repo root.

        A naive implementation that requires a non-None `allow_dir` before
        checking `path` at all would incorrectly reject this org entry."""
        entry = {
            "rule_id": "aws-account-id",
            "match": "123456789012",
            "path": "src/",
            "reason": "org fixture",
        }
        finding = _make_finding(
            rule_id="aws-account-id", match="123456789012", file_path="src/config.py"
        )
        assert entry_covers(entry, finding, allow_dir=None) is True

    def test_exact_path_without_trailing_slash_is_not_a_directory_prefix(self):
        """`path = "tests/data"` (no trailing slash) names an exact file, not
        a directory prefix.

        A naive implementation that treats any non-empty `path` as a prefix
        (dropping the `endswith("/")` check) would incorrectly cover this
        finding, since "tests/data/pii.csv" starts with the string
        "tests/data"."""
        entry = {"rule_id": "bsn", "match": "123456782", "path": "tests/data", "reason": "fixture"}
        finding = _make_finding(match="123456782", file_path="tests/data/pii.csv")
        assert entry_covers(entry, finding) is False

    def test_non_intersecting_allow_dir_and_path_cover_nothing(self):
        """An entry from src/.zeppelin-allow scoped to `path = "lib/"` covers
        nothing: no finding can be both under lib/ (path scope) and under
        src/ (allow-file directory scope) at once.

        A naive implementation that ORs the two scope checks instead of
        ANDing them would incorrectly cover a finding under lib/."""
        entry = {"rule_id": "bsn", "match": "123456782", "path": "lib/", "reason": "fixture"}
        finding = _make_finding(match="123456782", file_path="lib/nested/file.py")
        assert entry_covers(entry, finding, allow_dir=Path("src")) is False

    def test_multiline_match_is_compared_in_full(self):
        """A `match` containing newlines is compared for exact equality across
        its entire content, not just its first line.

        A naive implementation that compares only
        `match.splitlines()[0]` (or otherwise truncates at the first
        newline) would incorrectly cover the second finding below, whose
        final line differs."""
        entry = {
            "rule_id": "hardcoded-secret",
            "match": "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----",
            "reason": "fixture",
        }
        same_finding = _make_finding(
            rule_id="hardcoded-secret",
            match="-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----",
            file_path="certs/fake.pem",
        )
        different_last_line = _make_finding(
            rule_id="hardcoded-secret",
            match="-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END DIFFERENT-----",
            file_path="certs/other.pem",
        )
        assert entry_covers(entry, same_finding) is True
        assert entry_covers(entry, different_last_line) is False


# ---------------------------------------------------------------------------
# Requirement: allow-list re-resolve (5.2 + 2.3)
# Spec: openspec/changes/tui-hide-allowed-findings/specs/tui/spec.md
# ---------------------------------------------------------------------------


class TestAllowListReResolve:
    """Re-calling apply_allow_list additively updates the in-memory finding set
    without touching the scan cache (task 2.3) and without re-executing plugins.

    These tests simulate the TUI's _refresh_after_allowlist_write flow:
    1. An initial apply_allow_list call reflects the first allow-file state.
    2. The allow file is mutated on disk (as the TUI does after a write).
    3. A second apply_allow_list call picks up the new entry.
    """

    # --- 5.2: exact-match entry ---

    def test_second_call_marks_newly_matching_finding(self):
        """Calling apply_allow_list again after appending an exact-match entry
        allows a finding that was not covered by the first call.

        Spec scenario: single allow-list action triggers in-memory re-resolve.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"

            finding_a = _make_finding(rule_id="email", match="ops@example.test")
            finding_b = _make_finding(rule_id="bsn", match="123456782")

            # First pass: only finding_a is covered
            allow_file.write_text(
                '[[allow]]\nrule_id = "email"\nmatch = "ops@example.test"\n'
                'reason = "Role-based email"\n'
            )
            apply_allow_list([finding_a, finding_b], root)
            assert finding_a.allowed is True
            assert finding_b.allowed is False

            # Append entry for finding_b — simulates TUI writing after user action
            allow_file.write_text(
                '[[allow]]\nrule_id = "email"\nmatch = "ops@example.test"\n'
                'reason = "Role-based email"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "Synthetic test BSN"\n'
            )

            # Second pass: finding_b is now also covered; finding_a stays allowed
            apply_allow_list([finding_a, finding_b], root)
            assert finding_a.allowed is True, "Previously-allowed finding must stay allowed"
            assert finding_b.allowed is True, "Newly-matching finding must become allowed"
            assert finding_b.allow_reason == "Synthetic test BSN"

    def test_already_allowed_finding_skipped_on_second_call(self):
        """Re-calling apply_allow_list is idempotent for already-allowed findings.

        The `if finding.allowed: continue` guard prevents double-processing.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "First call reason"\n'
            )
            finding = _make_finding()
            apply_allow_list([finding], root)
            assert finding.allowed is True
            assert finding.allow_reason == "First call reason"

            # Mutate the file — new reason should NOT overwrite because the guard skips it
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Second call reason"\n'
            )
            apply_allow_list([finding], root)
            assert finding.allowed is True
            assert finding.allow_reason == "First call reason", (
                "Reason must not be overwritten — already-allowed findings are skipped"
            )

    # --- 5.2: rule-scoped wildcard entry ---

    def test_second_call_wildcard_covers_all_findings_in_path(self):
        """After appending a rule-scoped wildcard (no match, only path + rule_id),
        every finding with that rule_id under the path scope becomes allowed.

        Spec scenario: wildcard rule allows additional findings.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests" / "fixtures").mkdir(parents=True)
            allow_file = root / ".zeppelin-allow"

            findings = [
                _make_finding(match="111111110", file_path="tests/fixtures/one.py"),
                _make_finding(match="222222224", file_path="tests/fixtures/two.py"),
                _make_finding(match="333333336", file_path="src/app.py"),
            ]

            # First pass: no entries — nothing allowed
            allow_file.write_text("")
            apply_allow_list(findings, root)
            assert all(f.allowed is False for f in findings)

            # Append a wildcard entry scoped to tests/fixtures/
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\n'
                'path = "tests/fixtures/"\n'
                'reason = "Synthetic BSN test fixtures"\n'
            )
            apply_allow_list(findings, root)

            # Only the findings under tests/fixtures/ are now allowed
            assert findings[0].allowed is True
            assert findings[0].allow_reason == "Synthetic BSN test fixtures"
            assert findings[1].allowed is True
            assert findings[1].allow_reason == "Synthetic BSN test fixtures"
            # src/app.py is outside the scoped path — must not be allowed
            assert findings[2].allowed is False

    def test_second_call_wildcard_different_rule_id_not_matched(self):
        """A wildcard scoped to rule_id='bsn' must not match a finding with rule_id='email'."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_file = root / ".zeppelin-allow"
            allow_file.write_text("")

            finding = _make_finding(rule_id="email", match="ops@example.test")
            apply_allow_list([finding], root)
            assert finding.allowed is False

            # Wildcard for 'bsn' — should not match an 'email' finding
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\npath = "src/"\nreason = "BSN fixtures only"\n'
            )
            finding_email = _make_finding(rule_id="email", match="ops@example.test")
            apply_allow_list([finding_email], root)
            assert finding_email.allowed is False

    # --- 2.3: cache file untouched ---

    def test_cache_file_untouched_across_two_resolve_calls(self):
        """apply_allow_list must NEVER read or write the scan cache.

        Writes a sentinel .zeppelin-cache.json, runs apply_allow_list twice
        with a file mutation between calls, then asserts mtime and content
        are unchanged.

        Spec task 2.3: verify it does not touch the scan cache.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_file = root / ".zeppelin-cache.json"

            # Sentinel cache content — any valid-ish content works
            sentinel_content = '{"version": 1, "entries": {}}'
            cache_file.write_text(sentinel_content)

            mtime_before = cache_file.stat().st_mtime
            size_before = cache_file.stat().st_size

            allow_file = root / ".zeppelin-allow"
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "First entry"\n'
            )
            finding = _make_finding()
            apply_allow_list([finding], root)

            # Mutate the allow file and call again
            allow_file.write_text(
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "First entry"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "ops@example.test"\n'
                'reason = "Added entry"\n'
            )
            finding2 = _make_finding(rule_id="email", match="ops@example.test")
            apply_allow_list([finding, finding2], root)

            # Cache must be completely untouched
            mtime_after = cache_file.stat().st_mtime
            size_after = cache_file.stat().st_size
            content_after = cache_file.read_text()

            assert mtime_after == mtime_before, (
                "apply_allow_list must not modify .zeppelin-cache.json mtime"
            )
            assert size_after == size_before, (
                "apply_allow_list must not modify .zeppelin-cache.json size"
            )
            assert content_after == sentinel_content, (
                "apply_allow_list must not modify .zeppelin-cache.json content"
            )

    def test_cache_file_untouched_even_with_no_matching_entry(self):
        """Cache is safe even when no findings are matched (no-op resolve)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_file = root / ".zeppelin-cache.json"
            cache_file.write_text('{"version": 1, "entries": {}}')
            mtime_before = cache_file.stat().st_mtime

            # No allow file, no matches
            finding = _make_finding()
            apply_allow_list([finding], root)

            assert cache_file.stat().st_mtime == mtime_before
