"""Tests for find_project_root().

Covers the two behavioural branches:
  1. Directory path -> returns the path itself
  2. File path      -> walks up from the file's parent looking for Zeppelin
                       markers (.zeppelin-cache.json, .zeppelin-allow); falls back
                       to the file's parent directory.
"""

from pathlib import Path

from zeppelin.config import find_project_root


class TestDirectoryPath:
    """SPEC pipeline-scanning/project-root-detection: directory paths are returned as-is."""

    def test_existing_directory_returns_itself(self, tmp_path):
        """SPEC pipeline-scanning/project-root-detection: existing directory returns itself."""
        sub = tmp_path / "myproject"
        sub.mkdir()
        assert find_project_root(sub) == sub

    def test_nonexistent_path_treated_as_directory(self, tmp_path):
        """Non-existent paths are treated as directories.

        SPEC: pipeline-scanning/project-root-detection
        """
        phantom = tmp_path / "does_not_exist"
        assert find_project_root(phantom) == phantom


class TestFileMarkerWalking:
    """File paths trigger upward marker walking regardless of relative/absolute.

    SPEC: pipeline-scanning/project-root-detection
    """

    def test_finds_zeppelin_toml(self, tmp_path):
        """SPEC pipeline-scanning/project-root-detection: .zeppelin.toml is a project root marker.

        Requirement: project-root-detection — the system SHALL recognize .zeppelin.toml
        as a project root marker (alongside .zeppelin-allow and .zeppelin-cache.json).
        """
        (tmp_path / ".zeppelin.toml").write_text("")
        deep = tmp_path / "src" / "lib"
        deep.mkdir(parents=True)
        f = deep / "utils.py"
        f.write_text("# placeholder")

        assert find_project_root(f) == tmp_path

    def test_finds_zeppelin_cache(self, tmp_path):
        """File with cache marker finds project root.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-cache.json").write_text("")
        deep = tmp_path / "a" / "b"
        deep.mkdir(parents=True)
        f = deep / "file.txt"
        f.write_text("content")

        assert find_project_root(f) == tmp_path

    def test_finds_zeppelin_allow(self, tmp_path):
        """File with allow marker finds project root.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-allow").write_text("")
        deep = tmp_path / "a" / "b"
        deep.mkdir(parents=True)
        f = deep / "file.txt"
        f.write_text("content")

        assert find_project_root(f) == tmp_path

    def test_stops_at_closest_marker(self, tmp_path):
        """Closest marker wins over higher ancestors.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-cache.json").write_text("")
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / ".zeppelin-allow").write_text("")
        deep = sub / "deep"
        deep.mkdir()
        f = deep / "file.txt"
        f.write_text("content")

        assert find_project_root(f) == sub

    def test_no_markers_falls_back_to_parent(self, tmp_path):
        """No markers falls back to file's parent directory.

        SPEC: pipeline-scanning/project-root-detection
        """
        deep = tmp_path / "a" / "b"
        deep.mkdir(parents=True)
        f = deep / "file.txt"
        f.write_text("content")

        assert find_project_root(f) == deep

    def test_file_in_directory_with_marker(self, tmp_path):
        """Marker in same directory as file is found.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-allow").write_text("")
        f = tmp_path / "file.txt"
        f.write_text("content")

        assert find_project_root(f) == tmp_path

    def test_relative_path(self, tmp_path, monkeypatch):
        """Relative file path resolves correctly.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-allow").write_text("")
        sub = tmp_path / "infra"
        sub.mkdir()
        (sub / "main.tf").write_text("# terraform")

        monkeypatch.chdir(tmp_path)
        assert find_project_root(Path("infra/main.tf")) == tmp_path

    def test_absolute_path(self, tmp_path):
        """Absolute file path resolves correctly.

        SPEC: pipeline-scanning/project-root-detection
        """
        (tmp_path / ".zeppelin-cache.json").write_text("")
        sub = tmp_path / "infra"
        sub.mkdir()
        f = sub / "main.tf"
        f.write_text("# terraform")

        assert f.is_absolute()
        assert find_project_root(f) == tmp_path


class TestIntegrationSingleFileScan:
    """Verifies the path calculation needed by the scanner.

    find_project_root must resolve to the directory containing .zeppelin-allow
    so the allow-list is correctly applied during single-file scans.

    SPEC: pipeline-scanning/project-root-detection
    """

    def test_project_root_points_to_allow_file_directory(self, tmp_path):
        """Project root enables allow-list for single-file scan.

        SPEC: pipeline-scanning/project-root-detection
        """
        project = tmp_path / "project"
        project.mkdir()
        (project / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "private-ip"\n'
            'match = "10.0.0.1"\n'
            'reason = "VPC CIDR, dev environment only"\n'
        )
        infra = project / "infra"
        infra.mkdir()
        f = infra / "monitoring.tf"
        f.write_text('host = "10.0.0.1"')

        result = find_project_root(f)
        assert result == project
        assert (result / ".zeppelin-allow").exists()

    def test_project_root_not_file_subdirectory(self, tmp_path):
        """Project root is not the file's immediate subdirectory when marker is higher.

        SPEC: pipeline-scanning/project-root-detection
        """
        project = tmp_path / "project"
        project.mkdir()
        (project / ".zeppelin-allow").write_text("")
        infra = project / "infra"
        infra.mkdir()
        f = infra / "monitoring.tf"
        f.write_text('host = "10.0.0.1"')

        assert find_project_root(f) != infra
