"""Scanning pipeline for Zeppelin.

Orchestrates the full scan: plugin loading, execution, deduplication,
allow-list resolution, confidence filtering, and TLP classification.
"""

import fnmatch
import logging
import os
import re
import stat
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from zeppelin.allowlist import ALLOW_FILENAME, apply_allow_list, is_allow_file
from zeppelin.cache import (
    CACHE_FILENAME,
    ScanCache,
    cache_file_problem,
    compute_config_hash,
    compute_file_hash,
    is_cache_file,
)
from zeppelin.config import ZeppelinConfig, suppressing_option, symlink_on_named_path
from zeppelin.fileutil import UNREADABLE, is_regular_file, open_regular, record_unread
from zeppelin.gitutil import file_at_commit
from zeppelin.models import (
    NOT_READ_REASONS,
    Category,
    FileNotRead,
    Finding,
    NarrowedOption,
    PluginError,
    PluginSkip,
    ScanContext,
    ScanNarrowing,
    ScanResult,
    TLPLevel,
    TrustLevel,
    is_pci_rule,
    is_red,
)
from zeppelin.pathutil import (
    escape_undecodable,
    excludes_whole_tree,
    match_glob,
    printable_path,
)
from zeppelin.plugins.base import (
    FatalPluginError,
    PluginExecutionError,
    PluginInitError,
    ScannerPlugin,
    registry,
)
from zeppelin.redaction import discard_reserved

logger = logging.getLogger(__name__)

# Re-exported for backwards compatibility: the fatal plugin-error family now
# lives in ``zeppelin.plugins.base`` (the strict-init contract belongs to the
# plugin system), but existing ``from zeppelin.scanner import PluginInitError``
# imports must keep resolving, alongside the two newer names. ``is_red`` and
# ``is_pci_rule`` live in ``zeppelin.models``, where masking needs them.
__all__ = [
    "FatalPluginError",
    "PluginExecutionError",
    "PluginInitError",
    "Scanner",
    "is_pci_rule",
    "is_red",
]


# Excluded by default unless use_default_excludes is False.
# These directories contain third-party or generated content — never
# project-owned code or data. Scanning them produces noise and slows scans.
DEFAULT_EXCLUDES = [
    ".git/**",  # Git internals (history scanning handled separately)
    ".venv/**",  # Python virtual environment
    "venv/**",  # Python virtual environment (alternative naming)
    "**/node_modules/**",  # npm / yarn / pnpm packages
    "**/__pycache__/**",  # Python bytecode cache
]

# Zeppelin's own files, by name, with the one authority for each on whether
# given content is that file. A scan leaves such a file out only when it is
# what its name says: an allow file holds accepted match values and a cache
# holds raw matches, but a name alone would hide anything stored under it.
# A cache is left out only at the scan root, the one place a scan uses it.
OWN_FILES: dict[str, Callable[[bytes], bool]] = {
    ALLOW_FILENAME: is_allow_file,
    CACHE_FILENAME: is_cache_file,
}


def build_exclude_patterns(config: ZeppelinConfig) -> list[str]:
    """The exclude globs a scan under *config* applies, defaults included.

    Public because the paths a scan never visits also bound what other
    commands may act on: allow-file cleanup judges entries by the findings a
    scan produced, so it has to know which trees produce none.
    """
    patterns = list(config.exclude_paths)
    if config.use_default_excludes:
        patterns.extend(DEFAULT_EXCLUDES)
    return patterns


class TrustLevelNotAssignedError(Exception):
    """Raised when ``_classify()`` receives a finding whose trust_level is unset.

    Trust levels are assigned by ``_filter_by_confidence()``. A finding with
    ``trust_level=None`` reaching classification means its confidence was never
    evaluated against the thresholds — classifying it anyway could silently
    flip the TLP verdict. Failing loudly beats guessing.
    """


class TargetOutsideRootError(ValueError):
    """Raised when a ``targets`` entry resolves outside the scan root.

    A ``ValueError`` subclass, so the documented contract and every existing
    caller are unchanged — but a distinct type, so the CLI can turn exactly
    this failure into a usage error without also swallowing an unrelated
    ``ValueError`` from the scan. ``_natural_tlp``'s unknown-category guard is
    deliberately loud and must never be reported as a bad argument list.
    """


class SymlinkRefusedError(ValueError):
    """Raised when the scan root, or every named target, is a refused symlink.

    A refused path is never scanned, so returning a result would report GREEN
    for a scan that did not run. Raised before any side effect: no cache read
    or write, no plugin load.
    """


# The plugins that read ScanContext.scan_history.
_HISTORY_PLUGINS = frozenset({"gitleaks"})


class _OtherExcludes:
    """The exclude patterns in effect that are not the repository's own.

    Used to tell, for a file the full pattern set excludes, whether it would
    have been scanned without the repository's patterns. That is asked for
    every excluded file, so ``may_match`` first rules a file out by its name:
    a pattern can only match a path whose last segment matches the pattern's
    last segment that is not ``**``. (A trailing ``**`` that took in the file
    name would have matched the directory above it, and the walk does not
    look into a directory these patterns wholly exclude.)
    """

    def __init__(self, patterns: list[str]) -> None:
        self.patterns = patterns
        tails: list[str] | None = []
        for pattern in patterns:
            segments = pattern.strip("/").split("/")
            while segments and segments[-1] == "**":
                segments.pop()
            if not segments:
                # "**" matches every path.
                tails = None
                break
            tails.append(fnmatch.translate(os.path.normcase(segments[-1])))
        self._names = None if tails is None else re.compile("|".join(tails) or r"(?!)")

    def may_match(self, name: str) -> bool:
        """Whether a pattern can match a path that ends in the file name *name*."""
        if self._names is None or self._names.match(os.path.normcase(name)):
            return True
        if name.isascii():
            return False
        # A name that is not valid UTF-8 is also matched in its printable spelling.
        shown = escape_undecodable(name)
        return shown != name and self._names.match(os.path.normcase(shown)) is not None


class Scanner:
    """Main scanning pipeline."""

    def __init__(
        self,
        config: ZeppelinConfig,
        cache_mode: str = "auto",
        org_config_dir: Path | None = None,
        retain_pre_dedup: bool = False,
    ) -> None:
        """Build a scanner.

        ``retain_pre_dedup`` opts in to ``ScanResult.pre_dedup_findings``. It is
        off by default because the retained list is a second copy of the whole
        finding set; only allow-file cleanup needs it.
        """
        self._config = config
        self._cache_mode = cache_mode
        self._org_config_dir = org_config_dir
        self._retain_pre_dedup = retain_pre_dedup

    def scan(
        self,
        root: Path,
        *,
        project_root: Path | None = None,
        progress_callback: Callable[[str], None] | None = None,
        changed_files: list[Path] | None = None,
        targets: list[Path] | None = None,
        history_base: str | None = None,
    ) -> ScanResult:
        """Run the full scanning pipeline against a repository root or single file.

        Args:
            root: The repository root directory (or single file) to scan.
            progress_callback: Optional callable invoked with a status message
                string as each pipeline stage begins. Useful for updating a UI
                progress indicator.
            changed_files: When provided, file discovery is bypassed and the
                scan is constrained to these repo-relative paths (diff mode,
                ``--changed-since``). Excludes and regular-file filtering still
                apply, so an excluded or non-regular path is dropped. An empty
                or fully-dropped set scans nothing → GREEN. The scan root stays
                the repo ``root`` (distinct from single-file mode).
            history_base: The base ref of a diff scan. With ``scan_history``
                the history scan then covers ``<history_base>..HEAD`` only.
            targets: When provided, file discovery is bypassed and the scan is
                constrained to the file set these user-named targets expand to
                (explicit-target mode, multi-path ``zeppelin scan``). Elements
                are absolute or relative to ``root`` and must all be inside
                ``root``. A named *file* is scanned with **no** exclude
                filtering — a human naming a path outranks a default-scope
                glob, and dropping it would scan zero files and report GREEN. A
                named *directory* is walked with excludes applied, exactly as a
                full scan walks the root. Mutually exclusive with
                ``changed_files`` and with a ``root`` that is itself a file.

        Raises:
            ValueError: when ``targets`` is combined with ``changed_files`` or
                is given for a single-file scan root.
            TargetOutsideRootError: (a ``ValueError``) when a target resolves
                outside ``root``. Raised before any side effect — no cache
                read, no cache write, no plugin load — so a caller can report
                it as a usage error with nothing left on disk.
            SymlinkRefusedError: (a ``ValueError``) when ``root`` is a refused
                symlink, or ``targets`` is non-empty and every entry is one.
                Raised before any side effect, like ``TargetOutsideRootError``.
        """
        if _refused_named(root):
            raise SymlinkRefusedError(
                f"not scanning {printable_path(root)}: it is or is reached through "
                "a symbolic link, and symbolic links are not followed"
            )
        root = root.resolve()

        scan_start = time.perf_counter()

        resolved_targets: list[Path] = []
        if targets is not None:
            if changed_files is not None:
                raise ValueError(
                    "targets and changed_files are mutually exclusive: a human-named "
                    "target set bypasses excludes while a git-derived changed-file "
                    "set does not, so there is no single correct filtering rule"
                )
            if root.is_file():
                raise ValueError(
                    "targets cannot be combined with a scan root that is itself a file"
                )
            resolved_targets = self._resolve_targets(targets, root)

        def _progress(message: str) -> None:
            if progress_callback is not None:
                progress_callback(message)

        # Per-phase wall-clock timings (diagnostic only). A phase that does not
        # run (e.g. discovery in single-file mode) simply has no entry.
        phase_timings: dict[str, float] = {}

        @contextmanager
        def _phase(name: str) -> Iterator[None]:
            phase_start = time.perf_counter()
            try:
                yield
            finally:
                phase_timings[name] = time.perf_counter() - phase_start

        cache_file_errors: list[tuple[Path, str]] = []

        # Support scanning a single file
        single_file_mode = root.is_file()
        # Single-file, diff (changed_files), and explicit-target (targets) modes
        # all supply an explicit file set instead of walking the tree. They share
        # the discovery bypass and the missing-file cache-eviction skip (the
        # supplied list is not guaranteed to be the full repo inventory, so
        # eviction would wipe entries a later full scan still needs — even when
        # the target list happens to name the scan root itself).
        explicit_file_set = single_file_mode or changed_files is not None or targets is not None
        # Files that only the repository's own exclude patterns keep out of this scan.
        own_excluded: set[str] = set()
        if single_file_mode:
            single_file = root
            root = project_root.resolve() if project_root is not None else single_file.parent
            files = [single_file.relative_to(root)]
        elif changed_files is not None:
            # Diff mode: filter the supplied repo-relative paths the same way
            # _discover_files filters a walk — drop excluded paths, then keep
            # only regular files that are not symlinks and do not lie behind a
            # symlinked directory, so nothing outside the tree, no FIFO, special
            # or missing path reaches the readers.
            patterns = self._build_exclude_patterns()
            other = self._other_excludes()
            files = []
            for rel in changed_files:
                if not self._is_excluded(rel.as_posix(), patterns):
                    if _regular_file_in_tree(root, rel):
                        files.append(rel)
                elif (
                    other is not None
                    and not self._is_excluded(rel.as_posix(), other.patterns)
                    and _regular_file_in_tree(root, rel)
                ):
                    own_excluded.add(rel.as_posix())
            # sorted() to match _discover_files' deterministic ordering (git
            # diff output order is otherwise carried through unchanged).
            files = self._without_own_files(root, cache_file_errors, sorted(files))
        elif targets is not None:
            # Explicit-target mode. Named regular files enter the set directly
            # (no exclude filtering, mirroring single-file mode); named
            # directories are walked with excludes applied. Anything that is
            # neither (FIFO, socket, device, symlink) is dropped.
            named_files: set[Path] = set()
            target_dirs: list[Path] = []
            for target in resolved_targets:
                if target.is_dir():
                    target_dirs.append(target)
                elif is_regular_file(target):
                    named_files.add(target.relative_to(root))
            walked: set[Path] = set()
            # Discovery runs — and is reported — only when a directory was
            # named. A pure file list does no discovery, matching single-file
            # and diff mode, neither of which has a discovery phase entry.
            if target_dirs:
                _progress("Discovering files...")
                with _phase("discovery"):
                    for directory in target_dirs:
                        walked.update(
                            self._discover_files(root, start=directory, own_excluded=own_excluded)
                        )
                    walked = set(self._without_own_files(root, cache_file_errors, sorted(walked)))
            # A set, then sorted: overlap between a named file and a named
            # ancestor directory collapses, and argument order cannot change
            # the file list or its order.
            files = sorted(named_files | walked)
            # A file named as a target is scanned whatever the patterns say.
            own_excluded -= {named.as_posix() for named in named_files}
        else:
            _progress("Discovering files...")
            with _phase("discovery"):
                files = self._without_own_files(
                    root,
                    cache_file_errors,
                    self._discover_files(root, own_excluded=own_excluded),
                )

        # A real allow or cache file is left out whatever the patterns say.
        files_excluded = sum(1 for rel in own_excluded if not self._is_own_file(root, rel))

        # History is scanned when the scan walked the root itself, or for a
        # diff scan over its own commits; a single-file or explicit-target scan
        # covers a chosen file set.
        diff_history = changed_files is not None and history_base is not None
        context = ScanContext(
            root=root,
            files=files,
            scan_history=self._config.scan_history and (not explicit_file_set or diff_history),
            exclude_patterns=self._build_exclude_patterns(),
            history_range=f"{history_base}..HEAD" if diff_history else None,
        )

        _progress("Loading plugins...")
        plugins, plugins_skipped = self._load_plugins()
        plugins_ran = [plugin.name for plugin in plugins]
        if not plugins:
            logger.warning("No plugins loaded — scan will produce no findings")
            return ScanResult(
                tlp_level=TLPLevel.GREEN,
                plugins_ran=plugins_ran,
                plugins_skipped=plugins_skipped,
                scanned_file_count=len(files),
                narrowing=self._narrowing(files_excluded, False, [], []),
            )

        # Load cache (unless disabled)
        cache_path = root / CACHE_FILENAME
        cache = ScanCache.load(cache_path) if self._cache_mode != "off" else ScanCache()

        with _phase("plugins"):
            findings, timings, plugin_errors, files_not_read = self._run_plugins(
                plugins, context, cache, _progress
            )
            findings = self._without_own_file_history(root, findings)
        # Metadata keys the pipeline writes are reserved: whatever a plugin
        # stored under them (fresh or replayed from the cache) is dropped here,
        # before context adjustment writes them, so a value printed under one
        # of those names always comes from the pipeline.
        discard_reserved(findings)
        mark_secret_lines(findings)
        findings, list_suppressed = self._split_list_suppressed(findings)

        # Evict entries for files that no longer exist (skip when an explicit
        # file set was supplied — single-file or diff mode — because the list is
        # not the full repo, so eviction would wipe unrelated entries)
        if self._cache_mode != "off" and not explicit_file_set:
            existing = {str(f) for f in files}
            evicted = cache.evict_missing_files(existing)
            if evicted:
                logger.info("Evicted %d stale cache entries", evicted)

        # Save cache. "refresh" rebuilds and writes it back (recovery path for
        # poisoned/stale entries); "read-only" and "off" never write.
        if self._cache_mode in ("auto", "refresh"):
            cache.save(cache_path)

        _progress("Deduplicating...")
        with _phase("deduplication"):
            findings = self._deduplicate(findings)
            self._assign_csv_columns(findings, root)
            # Snapshot the plugin-produced set before the cross-plugin pass can
            # drop a rule_id that an allow entry still legitimately covers.
            pre_dedup_findings = list(findings) if self._retain_pre_dedup else []
            findings = self._deduplicate_cross_plugin(findings)
        _progress("Adjusting confidence...")
        with _phase("confidence_adjustment"):
            findings = self._adjust_confidence(findings, root)
        _progress("Checking allow-list...")
        with _phase("allow_list"):
            findings, allow_errors = self._apply_allow_list(findings, root)
        _progress("Classifying...")
        with _phase("classification"):
            active, suppressed = self._filter_by_confidence(findings)
            tlp_level = self._classify(active)
        suppressed.extend(list_suppressed)

        total_seconds = time.perf_counter() - scan_start

        return ScanResult(
            tlp_level=tlp_level,
            findings=active,
            suppressed=suppressed,
            allow_errors=allow_errors,
            cache_file_errors=cache_file_errors,
            timings=timings,
            phase_timings=phase_timings,
            total_seconds=total_seconds,
            plugins_ran=plugins_ran,
            plugins_skipped=plugins_skipped,
            plugin_errors=plugin_errors,
            pre_dedup_findings=pre_dedup_findings,
            scanned_file_count=len(files),
            files_not_read=files_not_read,
            narrowing=self._narrowing(
                files_excluded,
                context.scan_history and not _HISTORY_PLUGINS.isdisjoint(plugins_ran),
                plugins_ran,
                suppressed,
            ),
        )

    @staticmethod
    def _resolve_targets(targets: list[Path], root: Path) -> list[Path]:
        """Resolve explicit targets to absolute paths inside *root*.

        A target outside the scan root is a programming error in the caller —
        the caller resolves a root that contains all of its targets — so it
        raises rather than being silently dropped, which would shrink the scan
        set without telling anyone. The scan root itself is a legal target.

        A target that is a symlink to a file, or is reached through a symlink
        inside a project, is not followed: it is left out with a warning,
        wherever it points. When every target is left out, it raises
        :class:`SymlinkRefusedError` instead of scanning nothing.
        """
        resolved: list[Path] = []
        for target in targets:
            named = target if target.is_absolute() else root / target
            if _refused_named(named):
                logger.warning(
                    "Not scanning %s: it is or is reached through a symbolic link, "
                    "and symbolic links are not followed",
                    printable_path(target),
                )
                continue
            candidate = named.resolve()
            if candidate != root and root not in candidate.parents:
                raise TargetOutsideRootError(
                    f"target {printable_path(target)} is outside the scan root "
                    f"{printable_path(root)}"
                )
            resolved.append(candidate)
        if targets and not resolved:
            raise SymlinkRefusedError(
                "not scanning: every target is or is reached through a symbolic link, "
                "and symbolic links are not followed"
            )
        return resolved

    def _discover_files(
        self, root: Path, start: Path | None = None, own_excluded: set[str] | None = None
    ) -> list[Path]:
        """Walk the repo and return relative paths, respecting exclude_paths.

        Walks top-down and prunes wholly-excluded directory subtrees in place
        (``dirnames[:]``) so ``os.walk`` never descends into them — on a real
        checkout the excluded trees (``.git/``, ``.venv/``, ``node_modules/``,
        ``__pycache__/``) dominate the inode count. Files are still filtered
        individually, so the returned set and its sorted order are identical to
        a full-walk-then-filter implementation.

        ``start`` is the directory the walk begins at, defaulting to ``root``.
        An explicit-target scan passes a directory below the scan root; the
        returned paths and the exclude matching both stay in the ``root`` frame,
        because exclude patterns are written against the project frame and
        matching them against subdirectory-relative paths would silently change
        which files a pattern covers.

        ``own_excluded`` collects the paths of the regular files that only the
        repository's own exclude patterns keep out (see ``_OtherExcludes``).
        Only then is a wholly-excluded subtree looked into, and only one that
        no other pattern wholly excludes: it is enumerated, never read.
        """
        patterns = self._build_exclude_patterns()
        other = self._other_excludes() if own_excluded is not None else None
        if other is not None and start is not None and start != root:
            # The walk does not pass the directories above its start.
            above = start.relative_to(root).parts
            if any(
                self._dir_prunable("/".join(above[:depth]), other.patterns)
                for depth in range(1, len(above) + 1)
            ):
                other = None
        files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root if start is None else start):
            rel_dir = Path(dirpath).relative_to(root)
            base = "" if rel_dir == Path(".") else rel_dir.as_posix()

            # Prune subtrees that are provably wholly excluded so os.walk does
            # not descend into them. Mutating dirnames in place is required.
            # os.walk never descends a directory symlink either; dropping those
            # here as well is only so the skip can be logged.
            kept_dirs: list[str] = []
            for d in dirnames:
                rel_d = f"{base}/{d}" if base else d
                if self._dir_prunable(rel_d, patterns):
                    if (
                        other is not None
                        and not self._dir_prunable(rel_d, other.patterns)
                        and not os.path.islink(os.path.join(dirpath, d))
                    ):
                        self._count_excluded_tree(root, rel_d, other, own_excluded)
                    continue
                if os.path.islink(os.path.join(dirpath, d)):
                    logger.debug("Skipping symbolic link: %s", escape_undecodable(rel_d))
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for name in filenames:
                relative = f"{base}/{name}" if base else name
                if self._is_excluded(relative, patterns):
                    if (
                        other is not None
                        and not self._other_excludes_file(relative, name, other)
                        and is_regular_file(Path(dirpath, name))
                    ):
                        own_excluded.add(relative)
                    continue
                # Regular files only, checked without following symlinks: a
                # symlink may point outside the tree (or at an excluded file
                # such as .git/config), and a FIFO would block the reader.
                try:
                    mode = os.lstat(os.path.join(dirpath, name)).st_mode
                except OSError:
                    continue
                if stat.S_ISLNK(mode):
                    logger.debug("Skipping symbolic link: %s", escape_undecodable(relative))
                    continue
                if not stat.S_ISREG(mode):
                    continue
                files.append(Path(relative))
        return sorted(files)

    def _other_excludes(self) -> "_OtherExcludes | None":
        """The exclude patterns in effect without the repository's own, or None if it has none.

        An own pattern is taken out once per time the repository lists it: the
        same text as a default exclude, or given again with ``--exclude``,
        stays in effect from that other source.
        """
        own = Counter(self._config.repo_narrowing.exclude_paths)
        if not own:
            return None
        others: list[str] = []
        for pattern in self._config.exclude_paths:
            if own[pattern] > 0:
                own[pattern] -= 1
            else:
                others.append(pattern)
        if self._config.use_default_excludes:
            others.extend(DEFAULT_EXCLUDES)
        return _OtherExcludes(others)

    def _other_excludes_file(self, relative: str, name: str, other: "_OtherExcludes") -> bool:
        """Whether a pattern other than the repository's own excludes the file *relative*.

        Only valid for a file in a directory that no pattern of *other* wholly
        excludes, which is what lets the name test rule most files out.
        """
        return other.may_match(name) and self._is_excluded(relative, other.patterns)

    def _count_excluded_tree(
        self, root: Path, rel_dir: str, other: "_OtherExcludes", found: set[str]
    ) -> None:
        """Add to *found* the regular files under *rel_dir* that no pattern of *other* excludes.

        *rel_dir* is a directory the repository's own patterns wholly exclude.
        Directory entries only: no file is opened or stat-ed, and a
        subdirectory that *other* wholly excludes is not entered.
        """
        pending = [rel_dir]
        while pending:
            current = pending.pop()
            try:
                entries = os.scandir(root / current)
            except OSError:
                continue
            with entries:
                for entry in entries:
                    relative = f"{current}/{entry.name}"
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not self._dir_prunable(relative, other.patterns):
                                pending.append(relative)
                        elif entry.is_file(
                            follow_symlinks=False
                        ) and not self._other_excludes_file(relative, entry.name, other):
                            found.add(relative)
                    except OSError:
                        continue

    def _narrowing(
        self,
        files_excluded: int,
        history_scanned: bool,
        plugins_ran: list[str],
        suppressed: list[Finding],
    ) -> ScanNarrowing:
        """What the repository's configuration narrowed in this scan.

        Made from the record of the configuration, minus what changed nothing
        here: a plugin that ran after all, the options and detectors of a
        plugin that did not run, the cache option when no cache was read.
        """
        repo = self._config.repo_narrowing
        ran = set(plugins_ran)
        options: list[NarrowedOption] = []
        # History paths are filtered by the same patterns and cannot be counted.
        other = self._other_excludes()
        adds_a_pattern = other is not None and not set(repo.exclude_paths) <= set(other.patterns)
        if files_excluded or (history_scanned and adds_a_pattern):
            options.append(NarrowedOption("exclude_paths", "added"))
        plugins_disabled = tuple(name for name in repo.plugins_disabled if name not in ran)
        for entry in repo.options:
            if entry.option == "plugins.enabled":
                applies = bool(plugins_disabled)
            elif entry.option == "cache":
                applies = self._cache_mode in ("auto", "read-only")
            else:
                applies = entry.plugin is None or entry.plugin in ran
            if applies:
                options.append(entry)
        narrowed = {entry.option for entry in options}
        return ScanNarrowing(
            files_excluded=files_excluded,
            plugins_disabled=plugins_disabled,
            detectors_disabled={
                plugin: names for plugin, names in repo.detectors_disabled if plugin in ran
            },
            findings_suppressed=sum(1 for f in suppressed if suppressing_option(f) in narrowed),
            options=tuple(options),
        )

    def _without_own_files(
        self, root: Path, cache_file_errors: list[tuple[Path, str]], files: list[Path]
    ) -> list[Path]:
        """Drop each file that is the Zeppelin file its name says (see ``OWN_FILES``).

        Only files with one of those names are read. One that is not what its
        name says stays in the list and is scanned as ordinary content, and so
        does one that cannot be read. Named files never pass through here: a
        file the user names is scanned whatever it holds.

        A cache-named file that stays is added to *cache_file_errors*, a
        valid cache outside the scan root too; an allow-named one is reported
        by allow-list resolution.
        """
        if not self._config.use_default_excludes:
            return files
        kept: list[Path] = []
        for rel in files:
            is_own = OWN_FILES.get(rel.name)
            if is_own is not None:
                data = _read_regular(root / rel)
                if data is not None and rel.name == CACHE_FILENAME:
                    reason = cache_file_problem(data)
                    if reason is None and rel == Path(CACHE_FILENAME):
                        continue
                    reason = reason or "not at the scan root"
                    cache_file_errors.append((rel, f"{reason}; {self._cache_file_remedy(rel)}"))
                elif data is not None and is_own(data):
                    continue
            kept.append(rel)
        return kept

    def _is_own_file(self, root: Path, rel: str) -> bool:
        """Whether *rel* is a Zeppelin file that a scan leaves out for what it is."""
        is_own = OWN_FILES.get(rel.rsplit("/", 1)[-1])
        if is_own is None or not self._config.use_default_excludes:
            return False
        data = _read_regular(root / rel)
        return data is not None and is_own(data)

    def _cache_file_remedy(self, rel: Path) -> str:
        """What happens to, or is to be done with, a cache-named file that is not a cache."""
        if rel != Path(CACHE_FILENAME):
            return "delete it if it is a leftover of an earlier scan"
        if self._cache_mode in ("auto", "refresh"):
            return "this scan rewrites it, and the findings in it are gone on the next scan"
        return "delete it"

    def _without_own_file_history(self, root: Path, findings: list[Finding]) -> list[Finding]:
        """Drop history findings in a file that was a Zeppelin file in its commit.

        Plugins filter history by exclude globs, which do not name these
        files, so every past version of a real allow file arrives here with
        its accepted match values. The content in the finding's commit
        decides, as the content on disk does for the working tree; when it
        cannot be read the finding is kept. A cache counts only at the root.
        """
        if not self._config.use_default_excludes:
            return findings
        verdicts: dict[tuple[str, str], bool] = {}
        kept: list[Finding] = []
        for finding in findings:
            is_own = OWN_FILES.get(finding.file_path.rsplit("/", 1)[-1])
            if is_own is is_cache_file and finding.file_path != CACHE_FILENAME:
                is_own = None
            if finding.commit is None or is_own is None:
                kept.append(finding)
                continue
            key = (finding.commit, finding.file_path)
            if key not in verdicts:
                data = file_at_commit(root, finding.commit, finding.file_path)
                verdicts[key] = data is not None and is_own(data)
            if not verdicts[key]:
                kept.append(finding)
        return kept

    def _dir_prunable(self, rel_dir: str, patterns: list[str]) -> bool:
        """Return True only when descending ``rel_dir`` is provably pointless.

        A directory is safe to prune only when matching its own relative path
        guarantees that *every* descendant is also excluded. That holds exactly
        for subtree-terminated patterns — those whose final segment is ``**``
        (e.g. ``.git/**``, ``**/node_modules/**``): trailing ``**`` matches any
        number of further segments, so a matching directory's whole subtree
        matches too.

        It does NOT hold for non-subtree-terminated patterns, which must fall
        back to per-file filtering to stay byte-identical to the old behavior:

        - segment-only (``build/*``) matches direct files but not nested subtrees;
        - middle-glob (``a/**/c``) matches ``a/c`` but not ``a/c/d``;
        - literal file patterns (``notes.txt``) match a same-named path but
          nothing beneath it.
        """
        shown = escape_undecodable(rel_dir)
        return excludes_whole_tree(rel_dir, patterns) or (
            shown != rel_dir and excludes_whole_tree(shown, patterns)
        )

    def _build_exclude_patterns(self) -> list[str]:
        """Build the combined exclude pattern list once."""
        return build_exclude_patterns(self._config)

    def _is_excluded(self, relative_path: str, patterns: list[str]) -> bool:
        """Check if a path matches any exclude pattern (default + user-configured).

        A name that is not valid UTF-8 is also tried in its printable spelling
        (see ``escape_undecodable``), the only spelling a UTF-8 config file can
        hold — so the name a report shows can be copied into ``exclude_paths``.
        For every other name the two spellings are the same string.
        """
        if any(match_glob(relative_path, pattern) for pattern in patterns):
            return True
        shown = escape_undecodable(relative_path)
        return shown != relative_path and any(match_glob(shown, pattern) for pattern in patterns)

    def _load_plugins(self) -> tuple[list[ScannerPlugin], list[PluginSkip]]:
        """Get enabled plugins from the registry, configure each one.

        If ``plugins_enabled`` is set in config, only those plugins are loaded.
        Otherwise, loads all default-enabled plugins (excluding plugins
        registered with ``default_enabled=False``).

        Returns the loaded plugins plus a diagnostic ``plugins_skipped`` list
        (see :class:`PluginSkip`): every default-enabled plugin absent from the
        effective enabled set (reason ``"cli_flag"`` when it was removed via
        ``--disable-plugin``, else ``"config"``), every enabled name the
        registry does not know, and every plugin module that failed to import
        (both reason ``"unknown"``). Opt-in plugins (``default_enabled=False``)
        that were simply never enabled are NOT recorded — absence of an opt-in
        is not a degradation signal, unlike a failed import.
        """
        enabled = self._config.plugins_enabled
        skipped: list[PluginSkip] = []
        # A module that fails to import never reaches registry.register(), so it
        # is missing from every registry accessor. It is reported on both paths:
        # the failed import took its intended default_enabled value with it, so
        # it cannot be dismissed as a normal opt-in absence.
        unregistered = registry.unregistered_modules

        if enabled is not None:
            plugins = []
            for name in enabled:
                plugin = registry.get(name)
                if plugin is None:
                    logger.warning("Plugin %r not found in registry, skipping", name)
                    skipped.append(PluginSkip(name=name, reason="unknown"))
                    continue
                plugins.append(plugin)

            # A failed-import module named in plugins_enabled was just flagged
            # by the loop above; don't record it a second time below.
            unregistered -= {skip.name for skip in skipped}

            # Record default-enabled plugins dropped from the effective set.
            disabled_via_cli = set(self._config.plugins_disabled_via_cli)
            effective = set(enabled)
            for name in registry.default_names:
                if name not in effective:
                    reason = "cli_flag" if name in disabled_via_cli else "config"
                    skipped.append(PluginSkip(name=name, reason=reason))
        else:
            plugins = registry.get_default()

        # Sorted so the reported order is stable across runs.
        skipped.extend(PluginSkip(name=name, reason="unknown") for name in sorted(unregistered))

        for plugin in plugins:
            config = self._config.plugin_config(plugin.name)
            plugin.configure(config)

        return plugins, skipped

    def _run_plugins(
        self,
        plugins: list[ScannerPlugin],
        context: ScanContext,
        cache: ScanCache,
        progress: Callable[[str], None] = lambda _msg: None,
    ) -> tuple[list[Finding], dict[str, float], list[PluginError], list[FileNotRead]]:
        """Execute each plugin and collect all findings.

        When caching is enabled and a plugin supports it, files whose content
        hash, plugin version, and plugin configuration hash match a cache entry are served
        from cache.
        Only changed/new files are passed to the plugin for scanning.

        Returns the collected findings, a ``name -> seconds`` mapping of each
        plugin's ``scan()`` wall-clock time, the non-fatal plugin failures, and
        the files a plugin asked the shared reader for and did not get.
        A plugin gets no timing entry if its ``scan()`` was never invoked (fully
        cached) or raised (caught below).

        A plugin that raises contributes nothing to the findings — its cache
        hits are only extended onto the result once the whole plugin body has
        succeeded, so they are discarded along with its fresh results. The same
        holds for the files it did not read.
        """
        all_findings: list[Finding] = []
        timings: dict[str, float] = {}
        errors: list[PluginError] = []
        # file -> plugin -> reason
        not_read: dict[str, dict[str, str]] = {}

        # Pre-compute file hashes once, shared across all plugins
        file_hashes: dict[str, str] = {}
        if self._cache_mode != "off":
            for rel_path in context.files:
                h = compute_file_hash(context.root, rel_path)
                if h is not None:
                    file_hashes[str(rel_path)] = h

        for plugin in plugins:
            progress(f"Running plugin: {plugin.name}")
            try:
                supports_cache = getattr(plugin, "supports_cache", True)
                # "off" disables the cache entirely (no precompute, lookup, or
                # store). "refresh" still participates in the cache path so
                # fresh results are stored and written back, but every lookup is
                # bypassed (treated as a miss) so no stale/poisoned entry is
                # ever served — fresh results overwrite the file's entries.
                use_cache = supports_cache and self._cache_mode != "off"
                serve_hits = use_cache and self._cache_mode != "refresh"

                if not use_cache:
                    start = time.perf_counter()
                    with record_unread() as noted:
                        findings = plugin.scan(context)
                    elapsed = time.perf_counter() - start
                    timings[plugin.name] = elapsed
                    logger.info(
                        "Plugin %r produced %d findings (cache disabled)",
                        plugin.name,
                        len(findings),
                    )
                    logger.info("Plugin %r scan took %.3fs", plugin.name, elapsed)
                    all_findings.extend(findings)
                    for fp, reason in _noted_files(noted, context).items():
                        not_read.setdefault(fp, {})[plugin.name] = reason
                    continue

                config_hash = compute_config_hash(self._config.plugin_config(plugin.name))

                # Split files into cache hits and misses
                cached_findings: list[Finding] = []
                missed_files: list[Path] = []
                unread: dict[str, str] = {}

                for rel_path in context.files:
                    fp = str(rel_path)
                    fh = file_hashes.get(fp)
                    if fh is None:
                        missed_files.append(rel_path)
                        continue

                    hit = (
                        cache.lookup_entry(fp, plugin.name, fh, plugin.version, config_hash)
                        if serve_hits
                        else None
                    )
                    if hit is not None:
                        cached_findings.extend(hit.findings)
                        if hit.not_read is not None:
                            unread[fp] = hit.not_read
                    else:
                        missed_files.append(rel_path)

                # Scan only missed files
                if missed_files:
                    reduced_context = ScanContext(
                        root=context.root,
                        files=missed_files,
                        scan_history=context.scan_history,
                        exclude_patterns=context.exclude_patterns,
                    )
                    start = time.perf_counter()
                    with record_unread() as noted:
                        fresh_findings = plugin.scan(reduced_context)
                    elapsed = time.perf_counter() - start
                    timings[plugin.name] = elapsed
                    logger.info("Plugin %r scan took %.3fs", plugin.name, elapsed)
                    fresh_unread = _noted_files(noted, reduced_context)
                else:
                    fresh_findings = []
                    fresh_unread = {}
                unread.update(fresh_unread)

                # Store fresh results in cache
                # Group fresh findings by file so we can store per-file entries
                fresh_by_file: dict[str, list[Finding]] = {}
                for f in fresh_findings:
                    fresh_by_file.setdefault(f.file_path, []).append(f)

                for rel_path in missed_files:
                    fp = str(rel_path)
                    fh = file_hashes.get(fp)
                    if fh is None:
                        continue
                    reason = fresh_unread.get(fp)
                    # Unreadable is a state of this moment, not of the hashed content.
                    if reason == UNREADABLE:
                        continue
                    file_findings = fresh_by_file.get(fp, [])
                    cache.store(
                        fp, plugin.name, fh, plugin.version, config_hash, file_findings, reason
                    )

                total = len(cached_findings) + len(fresh_findings)
                logger.info(
                    "Plugin %r: %d findings (%d cached, %d fresh from %d files)",
                    plugin.name,
                    total,
                    len(cached_findings),
                    len(fresh_findings),
                    len(missed_files),
                )
                all_findings.extend(cached_findings)
                all_findings.extend(fresh_findings)
                for fp, reason in unread.items():
                    not_read.setdefault(fp, {})[plugin.name] = reason

            except FatalPluginError:
                # Fatal plugin errors (cannot-start or failed-to-complete) are
                # surfaced so the CLI can exit cleanly rather than continue with
                # a degraded plugin set.
                raise
            except Exception as exc:
                logger.exception("Plugin %r failed during scan", plugin.name)
                errors.append(PluginError(name=plugin.name, message=str(exc)))
        files_not_read = [
            FileNotRead(
                path=fp,
                reason=min(reasons.values(), key=NOT_READ_REASONS.index),
                plugins=tuple(reasons),
            )
            for fp, reasons in sorted(not_read.items())
        ]
        return all_findings, timings, errors, files_not_read

    def _split_list_suppressed(
        self, findings: list[Finding]
    ) -> tuple[list[Finding], list[Finding]]:
        """Split off the findings a plugin marked as suppressed by a suppression list.

        Returns the other findings and the marked ones, the latter with trust
        level SUPPRESSED and one per id. Done before any deduplication: a
        marked finding must never win over another plugin's unmarked finding
        of the same value, which may even share its id (gitleaks and
        secrets_regex have rule ids in common). A marked finding whose id an
        unmarked finding has is dropped, so ids stay unique in the result.
        """
        marked = [f for f in findings if suppressing_option(f) is not None]
        if not marked:
            return findings, []
        kept = [f for f in findings if suppressing_option(f) is None]
        kept_ids = {f.id for f in kept}
        by_id: dict[str, Finding] = {}
        for finding in marked:
            if finding.id not in kept_ids:
                by_id.setdefault(finding.id, finding)
        for finding in by_id.values():
            finding.trust_level = TrustLevel.SUPPRESSED
        return kept, list(by_id.values())

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        """Remove duplicate findings (same id from overlapping plugins).

        Exactly one finding survives per id: the highest-confidence one, except
        that a finding of a higher natural TLP level wins regardless of
        confidence. A shared id means a shared rule_id, which real plugins only
        ever report under one category, so the exception only matters for a
        forged cache entry; keeping one finding keeps ids unique in output.
        """
        best: dict[str, Finding] = {}
        for finding in findings:
            existing = best.get(finding.id)
            if existing is None or self._outranks(finding, existing):
                best[finding.id] = finding
        return list(best.values())

    def _outranks(self, finding: Finding, other: Finding) -> bool:
        level = self._natural_tlp(finding) == TLPLevel.RED
        other_level = self._natural_tlp(other) == TLPLevel.RED
        if level != other_level:
            return level
        return finding.confidence > other.confidence

    def _keep_best(self, group: list[Finding]) -> list[Finding]:
        """Return the findings to keep from a group of duplicates.

        The highest-confidence finding is kept, but it never hides a finding
        with a higher natural TLP level: that finding (the best of its level)
        is kept as well. Otherwise a non-secret reported at the same place with
        a higher confidence, by another plugin or from a forged cache entry,
        would turn a RED finding into an AMBER one.
        """
        if len(group) == 1:
            return group
        kept: list[Finding] = []
        for level in (TLPLevel.RED, TLPLevel.AMBER):
            members = [f for f in group if self._natural_tlp(f) == level]
            if not members:
                continue
            best = max(members, key=lambda f: f.confidence)
            if all(best.confidence > k.confidence for k in kept):
                kept.append(best)
        return kept

    def _assign_csv_columns(self, findings: list[Finding], root: Path) -> None:
        """Assign csv_column_index to findings in CSV files.

        Runs before cross-plugin dedup so that findings in different CSV
        columns are not collapsed. Mutates findings in-place.
        """
        from collections import defaultdict

        from zeppelin.fileutil import read_text
        from zeppelin.format_parsers import (
            detect_file_type,
            find_csv_column_for_match,
            parse_csv_context,
        )

        by_file: dict[str, list[Finding]] = defaultdict(list)
        for finding in findings:
            # A finding from git history is not on today's line of the file.
            if finding.line_number is not None and finding.commit is None:
                by_file[finding.file_path].append(finding)

        for file_path, file_findings in by_file.items():
            if detect_file_type(file_path) != "csv":
                continue

            content = read_text(root / file_path)
            if content is None:
                continue
            lines = content.splitlines()

            csv_ctx = parse_csv_context(lines)
            if csv_ctx is None:
                continue

            for finding in file_findings:
                assert finding.line_number is not None
                line_idx = finding.line_number - 1
                if line_idx < 0 or line_idx >= len(lines):
                    continue
                col = find_csv_column_for_match(lines[line_idx], finding.match, csv_ctx.dialect)
                if col is not None and finding.csv_column_index is None:
                    finding.csv_column_index = col

    def _deduplicate_cross_plugin(self, findings: list[Finding]) -> list[Finding]:
        """Second dedup pass: same match value at the same location from different plugins.

        Groups findings by (file_path, line_number, match, csv_column_index)
        and keeps the highest-confidence finding per group (see ``_keep_best``).
        This deduplicates true overlaps (e.g., same email found by regex_pii and gitleaks) while
        preserving distinct findings on the same line (e.g., BSN + IBAN + email
        in a SQL INSERT statement).

        Findings with line_number=None are never grouped (treated as unique).
        """
        ungrouped: list[Finding] = []
        groups: dict[tuple[str, int, str, int | None], list[Finding]] = {}

        for finding in findings:
            if finding.line_number is None:
                ungrouped.append(finding)
                continue
            key = (
                finding.file_path,
                finding.line_number,
                finding.match,
                finding.csv_column_index,
            )
            groups.setdefault(key, []).append(finding)

        result = list(ungrouped)
        for group in groups.values():
            result.extend(self._keep_best(group))
        return result

    def _adjust_confidence(self, findings: list[Finding], root: Path) -> list[Finding]:
        """Apply context-aware confidence adjustments."""
        from zeppelin.context_adjustment import adjust_confidence

        return adjust_confidence(findings, self._config.context_adjustment, root)

    def _apply_allow_list(
        self, findings: list[Finding], root: Path
    ) -> tuple[list[Finding], list[tuple[Path, str]]]:
        """Apply allow-list rules to mark findings as allowed.

        Checks .zeppelin-allow files and inline comments. The `zeppelin baseline`
        command writes to .zeppelin-allow, so baseline entries are picked up here.

        Returns (findings, parse_errors) where parse_errors lists any
        .zeppelin-allow files that failed to parse.
        """
        return apply_allow_list(findings, root, org_config_dir=self._org_config_dir)

    def _filter_by_confidence(
        self, findings: list[Finding]
    ) -> tuple[list[Finding], list[Finding]]:
        """Assign trust levels and split findings into active vs suppressed.

        Trust levels based on confidence thresholds:
        - >= high:   CONFIRMED (trusted, affects classification)
        - >= medium: REVIEW (flagged for review, still affects classification)
        - >= low:    LOW (reported but no classification impact)
        - < low:     SUPPRESSED (hidden unless --show-suppressed)
        """
        thresholds = self._config.thresholds
        active: list[Finding] = []
        suppressed: list[Finding] = []

        for f in findings:
            if f.confidence >= thresholds.high:
                f.trust_level = TrustLevel.CONFIRMED
                active.append(f)
            elif f.confidence >= thresholds.medium:
                f.trust_level = TrustLevel.REVIEW
                active.append(f)
            elif f.confidence >= thresholds.low:
                f.trust_level = TrustLevel.LOW
                active.append(f)
            else:
                f.trust_level = TrustLevel.SUPPRESSED
                suppressed.append(f)

        return active, suppressed

    def _classify(self, findings: list[Finding]) -> TLPLevel:
        """Determine the TLP level from active, non-allowed findings.

        Category + rule_id determine TLP level (deterministic):
        - SECRET (credentials) -> RED
        - PII with a financial / payment-card rule_id (PCI) -> RED
        - Any other findings (PII, INFRASTRUCTURE, CUSTOM) -> AMBER

        Trust level determines participation:
        - CONFIRMED + REVIEW: applies natural TLP level
        - LOW: shown in output, no classification impact
        - SUPPRESSED: hidden from output by default, no classification impact
        - Worst level wins. No participating findings -> GREEN.

        Every finding must have a trust level assigned (via
        _filter_by_confidence). Raises TrustLevelNotAssignedError otherwise.
        """
        effective_findings = [f for f in findings if not f.allowed]
        if not effective_findings:
            return TLPLevel.GREEN

        level = TLPLevel.GREEN
        for finding in effective_findings:
            if finding.trust_level is None:
                raise TrustLevelNotAssignedError(
                    f"Finding {finding.rule_id!r} in {finding.file_path} has no "
                    "trust level; _classify() requires findings to pass through "
                    "_filter_by_confidence() first so confidence is evaluated."
                )
            # Defensive: future callers may not pre-filter SUPPRESSED via _filter_by_confidence.
            if finding.trust_level in (TrustLevel.LOW, TrustLevel.SUPPRESSED):
                continue
            natural = self._natural_tlp(finding)
            level = _worst_tlp(level, natural)

        return level

    def _natural_tlp(self, finding: Finding) -> TLPLevel:
        """Map a finding to its natural TLP level. Deterministic -- confidence plays no role.

        Explicitly enumerates the known categories so a future ``Category``
        member is a compile-time / test-time failure rather than a silent
        AMBER default. ``is_red`` covers the SECRET + PCI-rule_id branches;
        every remaining known category resolves to AMBER.
        """
        if is_red(finding):
            return TLPLevel.RED
        if finding.category in (Category.PII, Category.INFRASTRUCTURE, Category.CUSTOM):
            return TLPLevel.AMBER
        raise ValueError(
            f"Unknown finding category {finding.category!r}; "
            "add an explicit branch in scanner._natural_tlp."
        )


def mark_secret_lines(findings: list[Finding]) -> None:
    """Flag every finding that may be a piece of a RED finding.

    A detector that reads a credential on its own terms reports a piece of it
    under another category: a host-shaped or address-shaped run of characters
    inside a password. Masked as what it claims to be, that finding would
    print a prefix of the password. Two rules flag it, within one file and
    commit; either is enough:

    - *Same line.* A finding has no column, so the line is the finest position
      two findings can be compared on: everything on the line of a RED finding
      is flagged. A finding without a line number can be anywhere in its file,
      so it is compared on the file alone. This holds whatever the detectors
      took for the match.
    - *Same text.* Plugins do not number lines alike (a lone carriage return
      starts a line for some, a CSV record is a row for others), so a piece
      can carry another line number than the credential. A finding whose match
      is contained in the match of a RED finding, or contains it, is flagged
      wherever in the file it was reported.

    Only masking changes; the finding keeps its category, confidence and TLP
    level. Runs on everything the plugins returned, before any finding is
    dropped, so a RED finding counts whether it ends up active, allowed or
    suppressed. The flag is not cached: it depends on what other plugins found.
    """
    by_file: dict[tuple[str, str | None], list[Finding]] = {}
    for finding in findings:
        by_file.setdefault((finding.file_path, finding.commit), []).append(finding)

    for file_findings in by_file.values():
        red = [f for f in file_findings if is_red(f)]
        if not red:
            for finding in file_findings:
                finding.on_secret_line = False
            continue
        red_lines = {f.line_number for f in red}
        unplaced = None in red_lines
        red_matches = sorted({f.match for f in red if f.match}, key=len)
        # One search finds a match inside any RED match: a hit cannot span
        # two of them unless the match itself holds the separator.
        haystack = _RED_SEPARATOR.join(red_matches)
        shares: dict[str, bool] = {}  # a data file repeats the same value many times
        for finding in file_findings:
            if unplaced or finding.line_number is None or finding.line_number in red_lines:
                finding.on_secret_line = True
                continue
            match = finding.match
            if match not in shares:
                shares[match] = _shares_text(match, red_matches, haystack)
            finding.on_secret_line = shares[match]


# Joins the RED matches of a file into one text to search.
_RED_SEPARATOR = "\x00"


def _shares_text(match: str, red_matches: list[str], haystack: str) -> bool:
    """Whether ``match`` is inside one of ``red_matches`` (shortest first), or holds one."""
    if not match:
        return False
    if _RED_SEPARATOR in match:
        if any(match in red for red in red_matches):
            return True
    elif match in haystack:
        return True
    for red in red_matches:
        if len(red) > len(match):
            break
        if red in match:
            return True
    return False


def _worst_tlp(a: TLPLevel, b: TLPLevel) -> TLPLevel:
    """Return the worst (most restrictive) TLP level."""
    order = {TLPLevel.GREEN: 0, TLPLevel.AMBER: 1, TLPLevel.RED: 2}
    return a if order[a] >= order[b] else b


def _noted_files(noted: dict[Path, str], context: ScanContext) -> dict[str, str]:
    """The files of *context* among the paths ``record_unread`` noted, with the reason."""
    if not noted:
        return {}
    return {
        str(rel_path): noted[path]
        for rel_path in context.files
        if (path := context.root / rel_path) in noted
    }


def _refused_named(path: Path) -> bool:
    """Whether a named scan root or target must not be followed (see ``symlink_on_named_path``)."""
    return symlink_on_named_path(path) is not None


def _read_regular(path: Path) -> bytes | None:
    """The bytes of *path*, or None unless it is a readable regular file (no symlink)."""
    handle = open_regular(path)
    if handle is None:
        return None
    try:
        with handle:
            return handle.read()
    except OSError:
        return None


def _regular_file_in_tree(root: Path, rel: Path) -> bool:
    """Whether ``root / rel`` is a regular file reached without following any symlink.

    *root* must already be resolved. Both the file itself and every directory
    between it and *root* are checked, since a symlinked directory leads out of
    the tree as surely as a symlinked file.
    """
    path = root / rel
    try:
        mode = path.lstat().st_mode
    except OSError:
        return False
    if stat.S_ISLNK(mode) or (stat.S_ISREG(mode) and path.parent.resolve() != path.parent):
        logger.debug("Skipping symbolic link: %s", printable_path(rel))
        return False
    return stat.S_ISREG(mode)
