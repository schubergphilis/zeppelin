"""Configuration system for Zeppelin.

Layered configuration: built-in defaults -> org .zeppelin.toml -> repo
.zeppelin.toml -> CLI overrides. Zero configuration is needed to get started.
"""

import contextlib
import copy
import errno
import logging
import math
import os
import secrets
import shutil
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from zeppelin import gitutil
from zeppelin.cache import CACHE_FILENAME
from zeppelin.models import NarrowedOption

if TYPE_CHECKING:
    from zeppelin.models import Finding
    from zeppelin.plugins.base import ConfigOption

logger = logging.getLogger(__name__)


# Fields that use additive list merge semantics across config layers.
# Every other list-valued plugin option retains replace-on-merge semantics.
# Keyed by (plugin_name, field_name). See design doc:
# openspec/changes/false-positive-hints/design.md (Decision 3).
_ADDITIVE_LIST_FIELDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("presidio_pii", "technical_terms"),
        ("presidio_pii", "technical_terms_exclude"),
        ("presidio_pii", "false_positive_hints"),
        ("presidio_pii", "false_positive_hints_exclude"),
        ("structured_pii", "false_positive_hints"),
    }
)

# Plugin options that decide which program runs, or with which arguments. The
# scanned repository's own .zeppelin.toml may not set them: only the org layer
# and the environment variable ZEPPELIN_<PLUGIN>_<OPTION> may.
TRUSTED_LAYER_ONLY_OPTIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("gitleaks", "binary"),
        ("gitleaks", "extra_args"),
    }
)

# Suppression lists: list options whose entries make the plugin set a finding
# aside because of its value. The plugin returns such a finding with the
# boolean True in its metadata under the option's key (see suppressing_option).
SUPPRESSION_LISTS: dict[str, tuple[str, ...]] = {
    "gitleaks": ("suppress_placeholder_values",),
    "structured_pii": ("false_positive_hints",),
}

# Additive fields whose repository entries are edited apart from the merged
# list (the settings screen's technical-terms editor), so ``load_config``
# records them in ``ZeppelinConfig.repo_list_entries``.
_REPO_TRACKED_LIST_FIELDS: frozenset[tuple[str, str]] = frozenset(
    {("presidio_pii", "technical_terms")}
)


class ZeppelinConfigError(Exception):
    """Raised for configuration errors (parse failures, invalid values)."""


def suppressing_option(finding: "Finding") -> str | None:
    """TOML path of the suppression list that suppressed *finding*, or None.

    Only the boolean True counts, and only under a list of the plugin that
    produced the finding: anything else leaves it an ordinary finding.
    """
    for key in SUPPRESSION_LISTS.get(finding.plugin, ()):
        if finding.metadata.get(key) is True:
            return f"plugins.{finding.plugin}.{key}"
    return None


@dataclass(slots=True)
class ThresholdConfig:
    """Confidence thresholds that control trust level assignment.

    high:   >= this value, finding is CONFIRMED (trusted, affects classification).
    medium: >= this value, finding is REVIEW (flagged, still affects classification).
    low:    >= this value, finding is LOW (reported but no classification impact).
    Below low: SUPPRESSED (shown only with --show-suppressed).
    """

    high: float = 0.8
    medium: float = 0.6
    low: float = 0.4

    def validate(self) -> None:
        """Check threshold ordering and bounds.

        Raises ZeppelinConfigError if thresholds are out of range or misordered.
        """
        for name, value in [("high", self.high), ("medium", self.medium), ("low", self.low)]:
            if not 0.0 <= value <= 1.0:
                raise ZeppelinConfigError(
                    f"Threshold '{name}' must be between 0.0 and 1.0, got {value}"
                )
        if not (self.high > self.medium > self.low):
            raise ZeppelinConfigError(
                f"Thresholds must be ordered high > medium > low, "
                f"got high={self.high}, medium={self.medium}, low={self.low}"
            )


@dataclass(slots=True)
class TuiConfig:
    """User-interface preferences for the interactive ``zeppelin interactive`` TUI.

    These settings are read only by the TUI. They do not affect scanning,
    classification, allow-list resolution semantics, or any non-interactive
    output format.
    """

    # When True, the scan-results screen hides allow-listed findings from the
    # rendered table after a successful allow-list action. The runtime ``h``
    # binding can override this for the session without modifying config.
    hide_allowed_after_action: bool = True

    # When True, the scan-results screen hides ``LOW``-trust findings from the
    # rendered table on mount. ``LOW``-trust findings are reported by the
    # scanner but do not affect TLP classification (see ``scanner._classify``).
    # The runtime ``l`` binding overrides this for the session without
    # modifying config. Default is ``False`` so LOW-trust findings remain
    # visible by default — they are deliberately surfaced for human review.
    hide_low_trust: bool = False


# Keys recognised under the ``[tui]`` table. Used to validate unknown keys.
_TUI_KNOWN_KEYS: frozenset[str] = frozenset({"hide_allowed_after_action", "hide_low_trust"})

# Plugin option keys a plugin still accepts but no longer declares in its
# ``config_schema()``, validated as the option they alias.
_PLUGIN_OPTION_ALIASES: dict[tuple[str, str], str] = {
    ("gitleaks", "confidence"): "min_confidence",
}


@dataclass(slots=True)
class ContextAdjustmentConfig:
    """Configuration for context-aware confidence adjustment."""

    # Co-occurrence boosting
    boost_same_line: float = 0.08
    boost_adjacent: float = 0.06
    boost_nearby: float = 0.04
    boost_cap: float = 0.95

    # Structured context lowering
    structured_lowering_factor: float = 0.5
    structured_lowering_enabled: bool = True

    # Test context flagging
    test_context_enabled: bool = True

    # File-type context adjustment (Pass 1.5)
    file_type_adjustment_enabled: bool = True
    env_boost_secret: float = 0.10
    env_boost_other: float = 0.08
    csv_boost_pii: float = 0.08
    csv_lowering_factor: float = 0.6
    json_yaml_boost_secret: float = 0.10
    json_yaml_boost_other: float = 0.08
    ini_boost_secret: float = 0.10
    ini_boost_other: float = 0.08
    credential_file_boost_secret: float = 0.10
    credential_file_boost_other: float = 0.08


@dataclass(slots=True)
class ZeppelinConfig:
    """Complete Zeppelin configuration after merging all layers."""

    # Path filtering
    exclude_paths: list[str] = field(default_factory=list)

    # Plugin selection: None means all registered plugins
    plugins_enabled: list[str] | None = None

    # Names removed from the effective set via ``--disable-plugin`` (CLI only).
    # Programmatic-only: load_config NEVER reads this from TOML — it exists so
    # the scanner can label a skipped plugin "cli_flag" vs "config". The CLI
    # populates it while applying --disable-plugin overrides.
    plugins_disabled_via_cli: list[str] = field(default_factory=list)

    # Plugin-specific config: plugin name -> config dict
    # Passed to each plugin's configure() method
    plugin_configs: dict[str, dict[str, Any]] = field(default_factory=dict)

    # Confidence thresholds
    thresholds: ThresholdConfig = field(default_factory=ThresholdConfig)

    # Scanning options
    scan_history: bool = False
    use_default_excludes: bool = True

    # Cache mode: "auto" (default), "read-only", or "off"
    cache: str = "auto"

    # Context-aware confidence adjustment
    context_adjustment: ContextAdjustmentConfig = field(default_factory=ContextAdjustmentConfig)

    # Interactive-mode (TUI) preferences. Read only by the TUI.
    tui: TuiConfig = field(default_factory=TuiConfig)

    # Per-term layer attribution for additive list fields (see _ADDITIVE_LIST_FIELDS).
    # Keyed by (plugin_name, field_name) -> {term: layer}, where layer is one of
    # "shipped", "org", or "repo". Populated during load_config and consumed by
    # the TUI to render shipped/org/repo sections for technical_terms. Never
    # written to disk — recomputed on every load.
    list_field_provenance: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)

    # The repository file's own entries of the fields in _REPO_TRACKED_LIST_FIELDS,
    # keyed like list_field_provenance. The merged list in plugin_configs stays
    # the effective one; this says which entries the repository itself lists,
    # including ones an inherited layer also lists. Filled by load_config and
    # kept current by the TUI settings screen; never written to disk directly.
    repo_list_entries: dict[tuple[str, str], list[str]] = field(default_factory=dict)

    # How the repository layer narrows a scan, compared with what it inherits
    # (see repo_scan_narrowing). Filled by load_config and kept current by the
    # TUI settings screen; never read from TOML, empty for a config built in code.
    # Derived from the layers, so two configurations with the same values are equal.
    repo_narrowing: "RepoNarrowing" = field(
        default_factory=lambda: NO_REPO_NARROWING, compare=False
    )

    def plugin_config(self, plugin_name: str) -> dict[str, Any]:
        """Get the config dict for a specific plugin (empty dict if none)."""
        return self.plugin_configs.get(plugin_name, {})


@dataclass(frozen=True, slots=True)
class CommandLineOverrides:
    """The command-line layer: configuration chosen for one invocation only.

    It sits on top of the configuration files (defaults -> org -> repo ->
    command line) and is applied to a *copy* of the loaded configuration by
    :meth:`applied`. The interactive UI keeps the file-derived configuration
    (what the settings screen edits and saves) separate from the effective one
    (what scans in the session use), so a one-off flag can never be written
    into a repository's ``.zeppelin.toml``. A new command-line option of the
    interactive commands that changes configuration belongs here, not in an
    in-place edit of the loaded configuration.
    """

    enable_plugins: tuple[str, ...] = ()
    disable_plugins: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.enable_plugins or self.disable_plugins)

    def plugins_enabled(self, configured: list[str] | None) -> tuple[list[str] | None, list[str]]:
        """Apply the plugin flags to a configured ``plugins_enabled`` value.

        Enables are applied before disables, on top of the configured list or,
        when it is ``None``, the default-enabled set. Returns the effective
        value and the names the disables actually removed (provenance for the
        scanner, which reports them as skipped by ``"cli_flag"``). Without
        plugin flags *configured* is returned unchanged.
        """
        if not (self.enable_plugins or self.disable_plugins):
            return configured, []
        from zeppelin.plugins.base import registry

        base = list(configured) if configured is not None else registry.default_names
        for name in self.enable_plugins:
            if name not in base:
                base.append(name)
        removed: list[str] = []
        for name in self.disable_plugins:
            if name in base:
                base.remove(name)
                removed.append(name)
        return base, removed

    def apply_to(self, config: ZeppelinConfig) -> None:
        """Apply the overrides to *config* in place (one-shot ``zeppelin scan``)."""
        if not self:
            return
        config.plugins_enabled, config.plugins_disabled_via_cli = self.plugins_enabled(
            config.plugins_enabled
        )

    def applied(self, config: ZeppelinConfig) -> ZeppelinConfig:
        """A copy of *config* with the overrides applied; *config* is not modified."""
        effective = copy.deepcopy(config)
        self.apply_to(effective)
        return effective


# Files by which a user *declares* a project: both are authored and committed,
# and both carry project identity (configuration and accepted findings).
DECLARATIVE_PROJECT_ROOT_MARKERS = frozenset(
    {
        ".zeppelin.toml",
        ".zeppelin-allow",
    }
)

# Everything :func:`find_project_root` recognises, including the cache file —
# a *derived* artifact Zeppelin writes itself, recording where a previous scan
# was framed rather than declaring a project. :func:`resolve_scan_root` treats
# the two kinds differently; see its docstring.
PROJECT_ROOT_MARKERS = DECLARATIVE_PROJECT_ROOT_MARKERS | {CACHE_FILENAME}

_CACHE_MARKER = frozenset({CACHE_FILENAME})


class MultiRootError(Exception):
    """Raised when scan targets do not share a single Zeppelin project frame.

    Carries the conflicting root directories in :attr:`roots` so a caller (the
    CLI) can name them without re-deriving them. Callers surface this as a
    usage error — never as a root widened to an ancestor of two projects, which
    would fuse two repositories into one TLP verdict, load both allow-lists
    into one namespace, and write a cache file into a directory the user never
    named.
    """

    def __init__(self, message: str, roots: Iterable[Path]) -> None:
        super().__init__(message)
        self.roots: tuple[Path, ...] = tuple(roots)


def _walk_up_for_marker(start: Path, markers: frozenset[str]) -> Path | None:
    """Nearest ancestor-or-self of *start* holding one of *markers*, or None.

    Shared by :func:`find_project_root` (which walks up from a file's parent
    for the full :data:`PROJECT_ROOT_MARKERS` set) and
    :func:`resolve_scan_root` (which walks up from each target's anchor, for
    the declarative markers and the cache file in separate passes). The
    filesystem root itself is never tested, matching the historical
    ``find_project_root`` loop.
    """
    current = start
    while current.parent != current:
        if any((current / marker).exists() for marker in markers):
            return current
        current = current.parent
    return None


# Placed deliberately by a project owner. The cache file is not one: Zeppelin
# writes it itself, so a scan would change how the next one is judged.
_PROJECT_BOUNDARY_MARKERS = DECLARATIVE_PROJECT_ROOT_MARKERS | {".git"}

# Same bound as the kernel's symlink-hop limit; anything beyond is a loop.
_MAX_LINK_HOPS = 40


def symlink_on_named_path(path: Path) -> Path | None:
    """The symlink that makes a named PATH unsafe to follow, or None.

    A named path is not followed when the way to it passes through a symlink
    that sits inside a project: a directory holding (or below one holding)
    ``.git``, ``.zeppelin.toml`` or ``.zeppelin-allow``. Such a link is
    repository content, as untrusted as one discovery would skip. A link
    outside every project, such as ``~/checkout -> /data/repo``, is the
    operator's own and is followed. A named file that is itself a symlink is
    never followed, wherever the link sits.

    The path is walked one component and one link hop at a time, so ``..``
    and chains of links are judged where they actually lead. Returns the
    offending link (as reached), or the last link of a chain that loops.
    """
    names_directory = path.is_dir()
    if path.is_absolute():
        current = Path(path.anchor)
        pending = list(path.parts[1:])
    else:
        current = Path(os.getcwd())
        pending = list(path.parts)
    hops = 0
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            current = current.parent
            continue
        candidate = current / part
        if not candidate.is_symlink():
            current = candidate
            continue
        named_file_link = not pending and not names_directory
        if named_file_link or _walk_up_for_marker(current, _PROJECT_BOUNDARY_MARKERS):
            return candidate
        hops += 1
        if hops > _MAX_LINK_HOPS:
            return candidate
        target = Path(os.readlink(candidate))
        if target.is_absolute():
            current = Path(target.anchor)
            target_parts = list(target.parts[1:])
        else:
            target_parts = list(target.parts)
        pending = target_parts + pending
    return None


def find_project_root(scan_target: Path) -> Path:
    """Find the project root directory for a scan target.

    For file paths, walks up from the file's parent directory looking for
    Zeppelin project markers (.zeppelin.toml, .zeppelin-allow,
    .zeppelin-cache.json). Returns the first directory that contains a
    marker, or the file's parent directory if none is found.

    For directories, returns the directory itself (unchanged).
    """
    if not scan_target.is_file():
        return scan_target

    resolved = scan_target.resolve()
    return _walk_up_for_marker(resolved.parent, PROJECT_ROOT_MARKERS) or resolved.parent


def resolve_clean_root(path: Path) -> Path:
    """Resolve the project root that ``clean`` anchors to.

    Inside a git working tree: the nearest ancestor of *path* holding a
    ``.zeppelin.toml``, searching no higher than the git top level, else the
    top level itself. Outside one: *path* itself, never walking upward.

    ``.zeppelin.toml`` outranks the git top level because ``load_config`` reads
    ``<root>/.zeppelin.toml`` and nothing else, so anchoring a
    subdirectory-rooted project at the git root would load the wrong config and
    put finding paths in a different frame from that subdirectory's allow
    entries — deleting all of them as stale. The walk stops at the top level
    because an unbounded one would let a ``~/.zeppelin.toml`` become the root
    and rewrite the allow files of every repository below it.

    Deliberately not ``find_project_root``: that returns a directory target
    unchanged, and it counts ``.zeppelin-allow`` as a marker — a subdirectory
    holding an allow file is the case this resolution exists to correct.
    """
    start = path.resolve()
    if not gitutil.is_git_repo(start):
        return start
    toplevel = gitutil.git_toplevel(start)
    if toplevel is None:
        return start

    top = Path(toplevel).resolve()
    current = start
    while current != top:
        if (current / ".zeppelin.toml").is_file():
            return current
        if current.parent == current:
            # start is not under top (an unusual worktree layout); the bounded
            # walk ran out without reaching it.
            return top
        current = current.parent
    return top


def resolve_scan_root(paths: Sequence[Path]) -> Path:
    """Resolve the single directory that frames a multi-target scan.

    The returned directory is what the scan uses for configuration loading,
    allow-list resolution, the cache file location, and as the base of every
    reported finding path.

    Each target is resolved and reduced to an *anchor*: the target itself when
    it is a directory, otherwise its parent. Every anchor then walks up —
    inclusive of the anchor — for markers, in two passes that treat the two
    *kinds* of marker differently:

    1. ``DECLARATIVE_PROJECT_ROOT_MARKERS`` (``.zeppelin.toml``,
       ``.zeppelin-allow``) — authored files that declare project identity.
       One shared directory is the root; disagreement is a refusal.
    2. Only when no anchor has a declarative root: the git conflict check
       below, which guards *every* undeclared outcome — the cache root and the
       common ancestor alike.
    3. Then ``CACHE_FILENAME``, which is a *derived* artifact recording where a
       previous scan was framed, not a declaration. It may frame the scan only
       when every anchor walks up to the same cache directory, and it can
       never cause a refusal.
    4. Otherwise the common ancestor of the anchors. Git is *not* used to pick
       the root, matching ``find_project_root``, which roots a marker-less
       file scan at the file's parent.

    The split exists because a file Zeppelin writes itself must not change how
    the next scan is framed. With the cache file treated as a declaration,
    ``zeppelin scan src/`` (which plants ``src/.zeppelin-cache.json``) made the
    subsequent ``zeppelin scan src/a.py README.md`` refuse as "different
    Zeppelin projects" inside a single repository, and deleting the cache file
    made the identical command work again. Keeping it in pass 2 rather than
    dropping it outright preserves the other direction: in a repository whose
    only marker is a cache file at the root, ``scan src/a.py src/b.py`` must
    not narrow to ``src/`` and plant a second cache file. A cache root shared
    by every anchor is an ancestor-or-self of all of them, so honouring it can
    only widen the frame, never narrow it.

    :func:`find_project_root` deliberately keeps the full marker set: the
    one-target frame is a separate concern, and narrowing it would relocate
    the cache file of every user who scans a subdirectory.

    This deliberately does **not** delegate to :func:`find_project_root` per
    path, nor apply it to the common ancestor: that function returns a
    directory target unchanged, so only file targets would ever search for
    markers. Applied to the common ancestor, ``logs/a.log logs/b.log`` would
    root at ``logs/`` while a single-target scan of ``logs/a.log`` roots at the
    project root — silently re-framing findings, the cache file, and which
    allow entries apply. Applied per path, ``src/`` and ``notes.md`` in one
    project would yield ``src/`` and the project root and look like a
    cross-project conflict. Anchoring first and walking up inclusive of the
    anchor removes that file/directory asymmetry.

    Raises:
        MultiRootError: when the targets do not share one frame — two or more
            distinct *declarative* project roots, a mix of declaratively
            rooted and unrooted anchors, or (no declaration anywhere) more
            than one distinct git result across the anchors, counting "no
            working tree" as a result: two working trees, or one working tree
            mixed with an anchor outside it. The git conflict applies whether
            the root would have come from a shared cache file or from the
            common ancestor.
        ValueError: when *paths* is empty.
    """
    if not paths:
        raise ValueError("resolve_scan_root() requires at least one path")

    anchors: list[Path] = []
    for path in paths:
        resolved = path.resolve()
        anchors.append(resolved if resolved.is_dir() else resolved.parent)

    marker_roots = [
        _walk_up_for_marker(anchor, DECLARATIVE_PROJECT_ROOT_MARKERS) for anchor in anchors
    ]
    distinct_roots = set(marker_roots)

    if len(distinct_roots) > 1:
        rooted = sorted({root for root in marker_roots if root is not None})
        unrooted = sorted(
            {anchor for anchor, root in zip(anchors, marker_roots, strict=True) if root is None}
        )
        if unrooted:
            named = ", ".join(str(path) for path in (*rooted, *unrooted))
            raise MultiRootError(
                f"paths do not share one Zeppelin project: "
                f"{', '.join(str(root) for root in rooted)} "
                f"does not contain {', '.join(str(path) for path in unrooted)} "
                f"({named}); scan them separately.",
                (*rooted, *unrooted),
            )
        raise MultiRootError(
            f"paths belong to different Zeppelin projects "
            f"({', '.join(str(root) for root in rooted)}); scan them separately.",
            rooted,
        )

    (marker_root,) = distinct_roots
    if marker_root is not None:
        return marker_root

    # Undeclared: git earns exactly one job here — conflict detection. It is
    # never used to *widen* the root (that would move the cache file for one
    # class of repository and not another).
    #
    # This guards *both* undeclared outcomes below — the cache root and the
    # common ancestor. Only a declaration skips it. Running it for the common
    # ancestor alone would make the refusal depend on whether an earlier scan
    # happened to leave a cache file above both anchors: two git repositories
    # under a `/parent` that holds one would fuse into a single TLP verdict,
    # with the cache file landing in a directory neither path named.
    #
    # ``None`` counts as a value in the conflict test, not as an abstention: a
    # working tree mixed with an anchor outside it is as split a frame as two
    # working trees, and it needs no Zeppelin marker to reach. All-``None``
    # (git unavailable, or no working tree anywhere) is one distinct value and
    # therefore still fail-soft.
    toplevels = [gitutil.git_toplevel(anchor) for anchor in anchors]
    if len(set(toplevels)) > 1:
        repos = sorted({Path(top) for top in toplevels if top is not None})
        outside = sorted(
            {anchor for anchor, top in zip(anchors, toplevels, strict=True) if top is None}
        )
        if outside:
            raise MultiRootError(
                f"paths do not share one git repository: "
                f"{', '.join(str(repo) for repo in repos)} "
                f"does not contain {', '.join(str(path) for path in outside)}; "
                f"scan them separately.",
                (*repos, *outside),
            )
        raise MultiRootError(
            f"paths belong to different git repositories "
            f"({', '.join(str(repo) for repo in repos)}); scan them separately.",
            repos,
        )

    # One git frame (or none at all): the cache file may now frame the scan,
    # but only unanimously. A cache root that some anchors share and others do
    # not says nothing about project identity — it says one subtree was
    # scanned on its own once — so it is dropped rather than refused. Refusing
    # here is exactly the reported bug: `zeppelin scan src/a.py` plants
    # `src/.zeppelin-cache.json`, and the next `scan src/a.py README.md` would
    # read "src does not contain <repo>".
    cache_roots = {_walk_up_for_marker(anchor, _CACHE_MARKER) for anchor in anchors}
    if len(cache_roots) == 1:
        (cache_root,) = cache_roots
        if cache_root is not None:
            return cache_root

    return Path(os.path.commonpath(anchors))


def load_config(
    project_root: Path,
    org_config_dir: Path | None = None,
) -> ZeppelinConfig:
    """Load configuration merged from defaults, optional org, and repo layers.

    Merge order: built-in defaults -> org `.zeppelin.toml` -> repo
    `.zeppelin.toml`. CLI overrides are applied separately by the CLI layer.

    When org_config_dir is None, behaves identically to the original two-layer
    merge (defaults -> repo).

    When org_config_dir is a directory that exists but contains no
    `.zeppelin.toml`, the org layer is silently skipped (a warning is logged).

    Raises ZeppelinConfigError if either file cannot be read, decoded, or
    parsed, or holds an invalid value.
    """
    config = load_inherited_config(org_config_dir)

    config_path = project_root / ".zeppelin.toml"
    raw = _load_toml_file(config_path, "")
    inherited = copy.deepcopy(config) if raw is not None else None
    if raw is not None:
        _reject_trusted_layer_only_options(raw, config_path)
        _apply_toml_file(config, raw, layer="repo", source_path=config_path)

    repo_plugins = _table((raw or {}).get("plugins"))
    for plugin_name, key in _REPO_TRACKED_LIST_FIELDS:
        entries = _string_list(_table(repo_plugins.get(plugin_name)).get(key))
        config.repo_list_entries[(plugin_name, key)] = list(dict.fromkeys(entries))

    config.thresholds.validate()
    if inherited is not None:
        config.repo_narrowing = repo_scan_narrowing(config, inherited)
    return config


def _reject_trusted_layer_only_options(raw: Mapping[str, Any], source_path: Path) -> None:
    """Raise if the repository configuration sets an option in ``TRUSTED_LAYER_ONLY_OPTIONS``."""
    plugins = raw.get("plugins")
    if not isinstance(plugins, dict):
        return
    for plugin_name, key in sorted(TRUSTED_LAYER_ONLY_OPTIONS):
        options = plugins.get(plugin_name)
        if isinstance(options, dict) and key in options:
            env = f"ZEPPELIN_{plugin_name.upper()}_{key.upper()}"
            raise ZeppelinConfigError(
                f"[plugins.{plugin_name}] {key} may not be set in the repository "
                f"configuration {source_path}: it controls a command Zeppelin runs on "
                f"the machine scanning the repository. Remove it, and set it in the org "
                f"configuration (--org-config) or with the {env} environment variable"
            )


def load_inherited_config(org_config_dir: Path | None = None) -> ZeppelinConfig:
    """Load what a repository inherits: built-in defaults plus the optional org layer.

    This is ``load_config`` without the repository's own ``.zeppelin.toml``,
    built by the same code path so the two can never disagree about how the
    lower layers merge. The TUI settings screen diffs against it on save, so
    that only values belonging to the repository layer are written back.

    Thresholds are not validated: the repository layer may legitimately be
    what makes an org-level threshold set consistent, and ``load_config``
    validates the merged result.

    Raises ZeppelinConfigError if the org file cannot be read, decoded, or
    parsed, or holds an invalid value.
    """
    config = ZeppelinConfig()

    # Seed plugin-owned shipped defaults (currently only presidio_pii additive
    # list fields). Done before the org/repo passes so that provenance stamps
    # and additive-merge accumulation work out of the box.
    _apply_shipped_defaults(config)

    if org_config_dir is not None:
        if not org_config_dir.is_dir():
            logger.warning(
                "Org config directory not found: %s — proceeding without org config",
                org_config_dir,
            )
        else:
            org_path = org_config_dir / ".zeppelin.toml"
            org_raw = _load_toml_file(org_path, "org config ")
            if org_raw is not None:
                _apply_toml_file(config, org_raw, layer="org", source_path=org_path)

    return config


def _load_toml_file(path: Path, kind: str) -> dict[str, Any] | None:
    """Parse the ``.zeppelin.toml`` at *path*, or None when there is none.

    Anything at the path that cannot be read as a TOML file (a directory, a
    dangling symlink, no permission, bytes that are not UTF-8) is a
    configuration error rather than an absent file: skipping it would scan
    with a layer silently missing.
    """
    if not os.path.lexists(path):
        return None
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ZeppelinConfigError(f"Failed to parse {kind}{path}: {e}") from e
    except UnicodeDecodeError as e:
        raise ZeppelinConfigError(f"Failed to parse {kind}{path}: not valid UTF-8 ({e})") from e
    # tomllib raises these outside TOMLDecodeError: an integer over Python's
    # int-to-str digit limit, and nesting deeper than the recursion limit.
    except (ValueError, RecursionError) as e:
        raise ZeppelinConfigError(f"Failed to parse {kind}{path}: {e}") from e
    except OSError as e:
        raise ZeppelinConfigError(f"Failed to read {kind}{path}: {e.strerror or e}") from e


def _apply_toml_file(
    config: ZeppelinConfig,
    raw: dict[str, Any],
    *,
    layer: Literal["org", "repo"],
    source_path: Path,
) -> None:
    """``_apply_toml`` for a loaded file: no unexpected error escapes as a crash."""
    try:
        _apply_toml(config, raw, layer=layer, source_path=source_path)
    except ZeppelinConfigError:
        raise
    except (ValueError, TypeError, OverflowError, OSError) as e:
        raise ZeppelinConfigError(f"Invalid configuration in {source_path}: {e}") from e


# ---------------------------------------------------------------------------
# Which layer narrowed this run's scan scope
# ---------------------------------------------------------------------------


def toml_sets_plugins_enabled(raw: Mapping[str, Any]) -> bool:
    """Whether *raw* assigns ``[plugins] enabled``.

    The same presence check ``_apply_toml`` performs, so the two can never
    disagree about what "sets" means. A merged ``ZeppelinConfig`` cannot answer
    this: ``plugins_enabled`` is assigned per layer, so the final value says
    what the plugin set is, not which layer decided it.
    """
    return "plugins" in raw and "enabled" in raw["plugins"]


def toml_adds_exclude_paths(raw: Mapping[str, Any]) -> bool:
    """Whether *raw* contributes at least one ``exclude_paths`` pattern.

    Unlike ``plugins_enabled``, exclude patterns accumulate across layers, so
    a contribution here is never cancelled by a later layer.

    Presence and truthiness only: ``_apply_toml`` has already rejected any
    value that is not a list of strings.
    """
    return bool(raw.get("exclude_paths"))


def org_narrowed_plugin_configs(
    org_raw: Mapping[str, Any],
    repo_raw: Mapping[str, Any],
    plugins_ran: Iterable[str],
) -> tuple[str, ...]:
    """Plugins whose options the org layer set and the repository did not.

    Per-plugin config merges one key at a time, so a key the repository never
    mentions leaves the org layer's value standing for this invocation alone —
    the same shape as ``plugins_enabled``, one level down.

    Deliberately asks only *which layer set this key*, never *does this key
    gate a finding's existence*. Which options are dangerous is a property of
    the plugins shipped today; a guard built on that list is correct until the
    next option is added and then silently wrong. Over-refusing on an option
    that turns out to be harmless costs one skipped optimization; under-
    refusing deletes an allow entry that still suppresses a real finding.

    Additive list fields are excluded: their org contribution accumulates
    rather than replacing, so it stands regardless of what the repository sets
    and is not narrowed by this asymmetry. ``structured_pii``'s hint field is
    the one additive field that still needs a guard, and it gets its own,
    provenance-based one.

    Scoped to *plugins_ran*: a plugin that never ran is already covered by the
    plugin-absence checks, for reasons of their own.
    """
    ran = set(plugins_ran)
    repo_plugins = repo_raw.get("plugins", {})
    narrowed: list[str] = []
    for name, org_options in org_raw.get("plugins", {}).items():
        # Same guard as _merge_plugin_configs: "enabled" is not a plugin name,
        # and a plugin config is always a table.
        if name == "enabled" or not isinstance(org_options, dict) or name not in ran:
            continue
        # A non-table repo value sets no key at all — _merge_plugin_configs
        # skips it. Treating it as a mapping here would run `in` against a
        # string and read a substring hit as "the repository set this key".
        repo_options = repo_plugins.get(name, {})
        if not isinstance(repo_options, dict):
            repo_options = {}
        if any(
            key not in repo_options
            for key in org_options
            if (name, key) not in _ADDITIVE_LIST_FIELDS
        ):
            narrowed.append(name)
    return tuple(narrowed)


def org_contributed_structured_hints(config: ZeppelinConfig) -> tuple[str, ...]:
    """``structured_pii.false_positive_hints`` terms the org layer introduced.

    Read from the provenance ``load_config`` already stamps, so no re-parse is
    needed. First-layer-wins stamping cannot tell a term only the org supplied
    from one the repo would have supplied too, which makes this over-inclusive
    rather than under-inclusive — the safe direction for a guard that withholds
    a destructive judgement.
    """
    provenance = config.list_field_provenance.get(("structured_pii", "false_positive_hints"), {})
    return tuple(term for term, layer in provenance.items() if layer == "org")


@dataclass(frozen=True, slots=True)
class OrgScanScopeRisk:
    """Ways an ``--org-config`` layer narrows what a scan of this run can find.

    Each field marks a scan-scope narrowing that belongs to the invocation
    rather than to the repository's committed configuration, which is the
    distinction ``zeppelin clean`` needs before it may delete an allow entry
    for covering nothing.

    Every field but ``narrowed_plugins`` carries the responsible names rather
    than a flag, because the report has to name them; the plugins dropped by
    an org ``plugins.enabled`` are already named by ``PluginSkip``.
    """

    narrowed_plugins: bool = False
    added_excludes: tuple[str, ...] = ()
    structured_hint_terms: tuple[str, ...] = ()
    narrowed_plugin_configs: tuple[str, ...] = ()


NO_ORG_SCAN_SCOPE_RISK = OrgScanScopeRisk()
"""No org layer, or one that narrows nothing."""


def org_scan_scope_risk(
    root: Path,
    org_config_dir: Path | None,
    config: ZeppelinConfig,
    plugins_ran: Iterable[str],
) -> OrgScanScopeRisk:
    """Which of this run's scan-scope narrowings came from the org config layer.

    *config* must be the already-merged configuration for the same *root* and
    *org_config_dir*, since ``structured_hint_terms`` is read from the
    provenance ``load_config`` stamped while merging it. *plugins_ran* comes
    from the scan this risk is being judged against, so the per-plugin check
    can ignore plugins that never ran — required rather than defaulted to
    ``()``, since an empty default would silently disable that check for any
    caller that forgets to pass it.

    Every other check re-parses both ``.zeppelin.toml`` files: the merged
    config records the resulting values, never which layer supplied them, and
    only the layer answers the question here. A missing file sets nothing,
    matching ``load_config``.
    """
    if org_config_dir is None:
        return NO_ORG_SCAN_SCOPE_RISK

    repo_raw = _read_toml(root / ".zeppelin.toml")
    org_raw = _read_toml(org_config_dir / ".zeppelin.toml")

    return OrgScanScopeRisk(
        # A repo-level plugins.enabled replaces the org's outright, so the
        # omission is then the repository's own steady state.
        narrowed_plugins=(
            toml_sets_plugins_enabled(org_raw) and not toml_sets_plugins_enabled(repo_raw)
        ),
        # No repo-side counterpart: the merge is additive, so nothing the
        # repository sets can cancel an org-contributed pattern.
        added_excludes=tuple(org_raw["exclude_paths"]) if toml_adds_exclude_paths(org_raw) else (),
        structured_hint_terms=org_contributed_structured_hints(config),
        narrowed_plugin_configs=org_narrowed_plugin_configs(org_raw, repo_raw, plugins_ran),
    )


# ---------------------------------------------------------------------------
# What the repository layer narrowed
# ---------------------------------------------------------------------------

_NEVER = "never"

# The change of a plugin option, away from the inherited value, that can reduce
# what a scan reports: a change code of models.NARROWING_CHANGES, or _NEVER.
# An option without an entry is reported as "changed" on any difference.
_PLUGIN_OPTION_NARROWS: dict[tuple[str, str], str] = {
    ("credential_files", "max_file_size"): "lowered",
    ("gitleaks", "min_confidence"): "lowered",
    ("gitleaks", "timeout"): _NEVER,
    ("gitleaks", "suppress_placeholder_values"): "added",
    ("infrastructure", "enabled_detectors"): "removed",
    ("infrastructure", "max_file_size"): "lowered",
    ("infrastructure", "internal_domains"): "removed",
    ("infrastructure", "flag_common_defaults"): "disabled",
    ("infrastructure", "flag_well_known_dns"): "disabled",
    ("presidio_pii", "enabled_entities"): "removed",
    ("presidio_pii", "ner_confidence_factor"): "lowered",
    ("presidio_pii", "single_name_penalty"): "lowered",
    ("presidio_pii", "min_score"): "raised",
    ("presidio_pii", "max_file_size"): "lowered",
    ("presidio_pii", "languages"): "removed",
    ("presidio_pii", "technical_terms"): "added",
    ("presidio_pii", "technical_terms_exclude"): _NEVER,
    ("presidio_pii", "false_positive_hints"): "added",
    ("presidio_pii", "false_positive_hints_exclude"): _NEVER,
    ("presidio_pii", "hint_penalty_single"): "raised",
    ("presidio_pii", "hint_penalty_multiple"): "raised",
    ("regex_pii", "enabled_detectors"): "removed",
    ("regex_pii", "max_file_size"): "lowered",
    ("secrets_regex", "enabled_detectors"): "removed",
    ("secrets_regex", "max_file_size"): "lowered",
    ("structured_pii", "pii_dataset_threshold"): _NEVER,
    ("structured_pii", "name_confidence"): "lowered",
    ("structured_pii", "name_ambiguous_confidence"): "lowered",
    ("structured_pii", "address_confidence"): "lowered",
    ("structured_pii", "address_ambiguous_confidence"): "lowered",
    ("structured_pii", "dob_confidence"): "lowered",
    ("structured_pii", "max_file_size"): "lowered",
    ("structured_pii", "sibling_boost_per_key"): "lowered",
    ("structured_pii", "sibling_boost_cap"): "lowered",
    ("structured_pii", "false_positive_hints"): "added",
    ("test_plugin", "count"): "lowered",
}

# The same for [context_adjustment]: every boost adds confidence and every
# factor multiplies it, so a lower number narrows.
_CONTEXT_ADJUSTMENT_NARROWS: dict[str, str] = {
    **dict.fromkeys(
        (
            "boost_same_line",
            "boost_adjacent",
            "boost_nearby",
            "boost_cap",
            "structured_lowering_factor",
            "env_boost_secret",
            "env_boost_other",
            "csv_boost_pii",
            "csv_lowering_factor",
            "json_yaml_boost_secret",
            "json_yaml_boost_other",
            "ini_boost_secret",
            "ini_boost_other",
            "credential_file_boost_secret",
            "credential_file_boost_other",
        ),
        "lowered",
    ),
    "structured_lowering_enabled": "enabled",
    # Switches the file-type boosts and the CSV lowering together.
    "file_type_adjustment_enabled": "changed",
    "test_context_enabled": _NEVER,
}

# And for the top-level scalars. The cache is special: only switching it on
# against an inherited "off" narrows (a committed cache can leave findings out).
_TOP_LEVEL_NARROWS: dict[str, str] = {
    "scan_history": "disabled",
    "use_default_excludes": "enabled",
    "cache": "enabled",
}


@dataclass(frozen=True, slots=True)
class RepoNarrowing:
    """How the repository's own ``.zeppelin.toml`` narrows a scan.

    Everything is relative to the configuration the repository inherits (the
    built-in defaults plus the org layer), and holds names only, never a
    configured value other than the repository's own exclude patterns, which
    the scanner needs to count the files they leave out.

    ``exclude_paths`` keeps a pattern as often as the repository's file lists
    it, so that the same pattern given by another source can be told apart.
    ``options`` does not hold ``exclude_paths``: whether the patterns narrowed
    a scan depends on the files of that scan.
    """

    exclude_paths: tuple[str, ...] = ()
    plugins_disabled: tuple[str, ...] = ()
    detectors_disabled: tuple[tuple[str, tuple[str, ...]], ...] = ()
    options: tuple[NarrowedOption, ...] = ()


NO_REPO_NARROWING = RepoNarrowing()
"""No repository file, or one that narrows nothing."""


def _narrowing_change(direction: str | None, current: Any, inherited: Any) -> str | None:
    """The change code for *current* against *inherited*, or None when it does not narrow."""
    if current == inherited or direction == _NEVER:
        return None
    match direction:
        case "raised" | "lowered":
            if not _is_number(current):
                return None
            if not _is_number(inherited):
                return direction
            return direction if (current > inherited) == (direction == "raised") else None
        case "added":
            narrows = set(_string_list(current)) - set(_string_list(inherited))
        case "removed":
            narrows = set(_string_list(inherited)) - set(_string_list(current))
        case "enabled":
            narrows = current is True
        case "disabled":
            narrows = current is False
        case _:
            return "changed"
    return direction if narrows else None


def _effective_option(config: ZeppelinConfig, plugin: str, key: str, default: Any) -> Any:
    """The value of a plugin option as the plugin reads it: the key, else a legacy alias."""
    conf = config.plugin_config(plugin)
    if key in conf:
        return conf[key]
    for (alias_plugin, alias), target in _PLUGIN_OPTION_ALIASES.items():
        if alias_plugin == plugin and target == key and alias in conf:
            return conf[alias]
    return default


def repo_scan_narrowing(config: ZeppelinConfig, inherited: ZeppelinConfig) -> RepoNarrowing:
    """What the repository layer of *config* narrows, compared with *inherited*.

    *config* is a file-derived configuration (no command-line overrides) and
    *inherited* what ``load_inherited_config`` returns for the same org layer.
    The repository's own values come from the comparison the settings save
    uses (``_config_to_toml_dict``), so both agree on what belongs to the
    repository; each is then judged by its direction table. An option without
    a direction is recorded as "changed": over-reporting is the safe side.
    """
    from zeppelin.plugins.base import registry

    schemas = {name: registry.get_schema(name) for name in registry.available}
    own = _config_to_toml_dict(config, schemas, inherited=inherited)
    own_plugins = _table(own.get("plugins"))
    options: list[NarrowedOption] = []

    def note(option: str, direction: str | None, current: Any, base: Any, plugin=None) -> None:
        change = _narrowing_change(direction, current, base)
        if change is not None:
            options.append(NarrowedOption(option, change, plugin))

    plugins_disabled: tuple[str, ...] = ()
    if "enabled" in own_plugins:
        base_enabled = (
            registry.default_names
            if inherited.plugins_enabled is None
            else inherited.plugins_enabled
        )
        still_on = set(own_plugins["enabled"])
        plugins_disabled = tuple(
            sorted(n for n in set(base_enabled) - still_on if n in registry.available)
        )
        if plugins_disabled:
            options.append(NarrowedOption("plugins.enabled", "removed"))

    for name in _MANAGED_TOP_LEVEL_KEYS:
        if name == "cache":
            # Any mode but "off" replays a cache file the repository can commit.
            if inherited.cache == "off" and own.get("cache", "off") != "off":
                options.append(NarrowedOption("cache", "enabled"))
        elif name != "exclude_paths" and name in own:
            note(name, _TOP_LEVEL_NARROWS.get(name), own[name], getattr(inherited, name))
    for name, value in _table(own.get("thresholds")).items():
        note(f"thresholds.{name}", "raised", value, getattr(inherited.thresholds, name))
    for name, value in _table(own.get("context_adjustment")).items():
        note(
            f"context_adjustment.{name}",
            _CONTEXT_ADJUSTMENT_NARROWS.get(name),
            value,
            getattr(inherited.context_adjustment, name),
        )

    detectors_disabled: list[tuple[str, tuple[str, ...]]] = []
    for plugin_name in sorted(own_plugins):
        if plugin_name == "enabled":
            continue
        by_key = {opt.key: opt for opt in schemas.get(plugin_name, [])}
        judged: set[str] = set()
        for key in own_plugins[plugin_name]:
            canonical = _PLUGIN_OPTION_ALIASES.get((plugin_name, key), key)
            if canonical in judged:
                continue
            judged.add(canonical)
            opt = by_key.get(canonical)
            default = opt.default if opt is not None else None
            value = _effective_option(config, plugin_name, canonical, default)
            base = _effective_option(inherited, plugin_name, canonical, default)
            option = f"plugins.{plugin_name}.{key}"
            if opt is not None and opt.type == "detectors":
                choices = list(opt.choices or [])
                kept = set(choices if value is None else value)
                was_on = set(choices if base is None else base)
                off = tuple(d for d in choices if d in was_on and d not in kept)
                if off:
                    detectors_disabled.append((plugin_name, off))
                    options.append(NarrowedOption(option, "removed", plugin_name))
                continue
            direction = _PLUGIN_OPTION_NARROWS.get((plugin_name, canonical))
            note(option, direction, value, base, plugin_name)

    inherited_excludes = set(inherited.exclude_paths)
    return RepoNarrowing(
        exclude_paths=tuple(p for p in config.exclude_paths if p not in inherited_excludes),
        plugins_disabled=plugins_disabled,
        detectors_disabled=tuple(detectors_disabled),
        options=tuple(options),
    )


def _read_toml(path: Path) -> dict[str, Any]:
    """Parse a ``.zeppelin.toml``, or an empty mapping when there is none.

    Only reached after ``load_config`` has already parsed the same files, so a
    syntax error has been raised long before this.
    """
    if not path.is_file():
        return {}
    with open(path, "rb") as f:
        return tomllib.load(f)


def _apply_shipped_defaults(config: ZeppelinConfig) -> None:
    """Seed shipped defaults from plugin config schemas.

    Currently only ``presidio_pii.technical_terms`` is seeded. Each shipped
    default term is stamped with provenance ``"shipped"`` so the TUI can
    distinguish it from org/repo additions.

    The lookup is guarded: if the plugin registry does not know about
    ``presidio_pii`` (e.g. in unit tests that never imported the plugin), or
    if the option is absent from the schema, the function is a silent no-op.
    Config defaults for the plugin are still applied by ``configure()`` at
    scan time — this helper only primes the additive-merge pipeline and the
    provenance map.
    """
    # Import inside the function to avoid a hard dependency on the plugin
    # package at module-import time (config.py is loaded very early).
    try:
        from zeppelin.plugins.base import registry
    except ImportError:
        return

    schema = registry.get_schema("presidio_pii")
    if not schema:
        return

    for option in schema:
        if option.key != "technical_terms":
            continue
        default_value = option.default
        if not isinstance(default_value, list):
            return

        pconf = config.plugin_configs.setdefault("presidio_pii", {})
        pconf["technical_terms"] = list(default_value)

        provenance = config.list_field_provenance.setdefault(
            ("presidio_pii", "technical_terms"), {}
        )
        for term in default_value:
            if isinstance(term, str) and term not in provenance:
                provenance[term] = "shipped"
        return


def _merge_plugin_configs(
    existing: dict[str, dict[str, Any]],
    incoming: dict[str, Any],
    *,
    layer: Literal["shipped", "org", "repo"] = "repo",
    provenance: dict[tuple[str, str], dict[str, str]] | None = None,
) -> None:
    """Merge an incoming ``[plugins]`` section into an existing plugin-config map.

    Mutates ``existing`` in place. Semantics:

    - One level deep: for each plugin in ``incoming``, ``incoming`` keys
      override ``existing`` keys at the top level of that plugin's config dict.
      Keys present in ``existing`` but absent from ``incoming`` are preserved.
    - Nested dicts within a plugin config are replaced, not recursively merged —
      e.g. if a plugin's existing config has ``{"rules": {"a": 1, "b": 2}}`` and
      the incoming layer supplies ``{"rules": {"a": 9}}``, the result is
      ``{"rules": {"a": 9}}``.
    - Non-dict values in ``incoming`` (for example a bare string at the plugin
      key) are silently ignored — plugin configs are always tables.
    - The ``"enabled"`` key is skipped. It is not a plugin name; the caller
      handles it separately via ``config.plugins_enabled``.

    **Additive list fields** (see ``_ADDITIVE_LIST_FIELDS``): when
    ``(plugin_name, value_key)`` is registered as additive and the incoming
    value is a list, the incoming terms are appended to the existing list
    rather than replacing it. Duplicates are removed while preserving first-
    seen insertion order. When ``provenance`` is supplied, each newly
    introduced term is stamped with ``layer``; terms already present from an
    earlier layer keep their existing stamp (first-layer wins).
    """
    for key, value in incoming.items():
        if key == "enabled" or not isinstance(value, dict):
            continue
        merged = dict(existing.get(key, {}))
        for value_key, value_val in value.items():
            if (key, value_key) in _ADDITIVE_LIST_FIELDS and isinstance(value_val, list):
                current = merged.get(value_key, [])
                if not isinstance(current, list):
                    current = []
                # Dedupe while preserving insertion order: existing entries
                # retain their slot; new entries are appended in order.
                combined = list(dict.fromkeys([*current, *value_val]))
                merged[value_key] = combined

                if provenance is not None:
                    prov_map = provenance.setdefault((key, value_key), {})
                    for term in value_val:
                        if not isinstance(term, str):
                            continue
                        if term not in prov_map:
                            prov_map[term] = layer
            else:
                merged[value_key] = value_val
        existing[key] = merged


def _apply_toml(
    config: ZeppelinConfig,
    raw: dict[str, Any],
    *,
    layer: Literal["shipped", "org", "repo"] = "repo",
    source_path: Path | None = None,
) -> None:
    """Apply parsed TOML data onto a config object.

    The ``layer`` keyword indicates which config layer this TOML came from.
    It is forwarded to ``_merge_plugin_configs`` so that additive list fields
    can attribute each term to the layer that introduced it. Defaults to
    ``"repo"`` for backwards compatibility with call sites that only process
    a single project-level config file.

    ``source_path`` is the path of the file the data was loaded from; it is
    named in every validation error.

    Every recognised key is type-checked before it is applied, and plugin
    options are checked against the plugin's ``config_schema()``. A value of
    the wrong type raises ``ZeppelinConfigError`` instead of being coerced:
    Python truthiness would read ``"false"`` as true, and a string where a
    list belongs would be iterated one character at a time.
    """
    if "exclude_paths" in raw:
        patterns = _require_str_list(raw["exclude_paths"], "exclude_paths", source_path)
        config.exclude_paths = list(config.exclude_paths) + patterns

    if "scan_history" in raw:
        config.scan_history = _require_bool(raw["scan_history"], "scan_history", source_path)

    if "use_default_excludes" in raw:
        config.use_default_excludes = _require_bool(
            raw["use_default_excludes"], "use_default_excludes", source_path
        )

    if "cache" in raw:
        value = raw["cache"]
        if not isinstance(value, str) or value not in ("auto", "off", "read-only"):
            raise ZeppelinConfigError(
                f"Invalid cache setting '{value}' in {source_path} — "
                f"must be 'auto', 'off', or 'read-only'"
            )
        config.cache = value

    # [plugins] table: "enabled" key + per-plugin subtables
    if "plugins" in raw:
        plugins_section = _require_table(raw["plugins"], "[plugins]", source_path)
        if "enabled" in plugins_section:
            config.plugins_enabled = _require_str_list(
                plugins_section["enabled"], "[plugins] enabled", source_path
            )
        for name, options in plugins_section.items():
            if name == "enabled":
                continue
            _require_table(options, f"[plugins.{name}]", source_path)
            _validate_plugin_options(name, options, source_path, layer=layer)

        _merge_plugin_configs(
            config.plugin_configs,
            plugins_section,
            layer=layer,
            provenance=config.list_field_provenance,
        )

    # Convenience shorthand: fans the same list into both PII plugins via _ADDITIVE_LIST_FIELDS.
    if "false_positive_hints" in raw:
        fph = _require_str_list(raw["false_positive_hints"], "false_positive_hints", source_path)
        _merge_plugin_configs(
            config.plugin_configs,
            {
                "presidio_pii": {"false_positive_hints": fph},
                "structured_pii": {"false_positive_hints": fph},
            },
            layer=layer,
            provenance=config.list_field_provenance,
        )

    # [thresholds] table
    if "thresholds" in raw:
        thresholds = _require_table(raw["thresholds"], "[thresholds]", source_path)
        for name in ("high", "medium", "low"):
            if name in thresholds:
                value = _require_number(thresholds[name], f"[thresholds] {name}", source_path)
                setattr(config.thresholds, name, value)

    # [context_adjustment] table: each key is typed by its dataclass field.
    if "context_adjustment" in raw:
        ca = _require_table(raw["context_adjustment"], "[context_adjustment]", source_path)
        adj = config.context_adjustment
        for adj_field in fields(ContextAdjustmentConfig):
            if adj_field.name not in ca:
                continue
            label = f"[context_adjustment] {adj_field.name}"
            if adj_field.type is bool:
                value = _require_bool(ca[adj_field.name], label, source_path)
            else:
                # Every number is a boost added to, a cap on, or a factor
                # multiplied into a confidence, so only [0, 1] is meaningful:
                # a negative boost or a factor above 1 inverts its purpose.
                value = _require_number(ca[adj_field.name], label, source_path, low=0.0, high=1.0)
            setattr(adj, adj_field.name, value)

    # [tui] table — strict-key validation: unknown keys or wrong types raise.
    if "tui" in raw:
        tui_section = _require_table(raw["tui"], "[tui]", source_path)
        unknown = set(tui_section) - _TUI_KNOWN_KEYS
        if unknown:
            raise ZeppelinConfigError(
                f"Unknown key(s) in [tui] section of {source_path}: {', '.join(sorted(unknown))}"
            )
        if "hide_allowed_after_action" in tui_section:
            config.tui.hide_allowed_after_action = _require_bool(
                tui_section["hide_allowed_after_action"],
                "[tui] hide_allowed_after_action",
                source_path,
            )
        if "hide_low_trust" in tui_section:
            config.tui.hide_low_trust = _require_bool(
                tui_section["hide_low_trust"], "[tui] hide_low_trust", source_path
            )


# ---------------------------------------------------------------------------
# Value validation
# ---------------------------------------------------------------------------


def _invalid(label: str, source_path: Path | None, expected: str, got: str) -> ZeppelinConfigError:
    return ZeppelinConfigError(
        f"Invalid value for {label} in {source_path}: expected {expected}, got {got}"
    )


def _require_table(value: Any, label: str, source_path: Path | None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ZeppelinConfigError(
            f"Invalid {label} section in {source_path}: expected a table, "
            f"got {type(value).__name__}"
        )
    return value


def _require_bool(value: Any, label: str, source_path: Path | None) -> bool:
    if not isinstance(value, bool):
        raise _invalid(label, source_path, "bool", type(value).__name__)
    return value


def _is_number(value: Any) -> bool:
    # bool is an int subclass; true/false is never a valid number here.
    return isinstance(value, int | float) and not isinstance(value, bool)


def _require_number(
    value: Any,
    label: str,
    source_path: Path | None,
    *,
    low: float | None = None,
    high: float | None = None,
) -> float:
    """A finite number, optionally within ``[low, high]``, as a float."""
    if not _is_number(value):
        raise _invalid(label, source_path, "a number", type(value).__name__)
    try:
        number = float(value)
    except OverflowError:
        raise _invalid(
            label, source_path, "a number", "an integer too large for a float"
        ) from None
    if not math.isfinite(number):
        raise _invalid(label, source_path, "a finite number", repr(value))
    if (low is not None and number < low) or (high is not None and number > high):
        raise _invalid(label, source_path, f"a number between {low} and {high}", repr(value))
    return number


def _require_str_list(value: Any, label: str, source_path: Path | None) -> list[str]:
    if not isinstance(value, list):
        raise _invalid(label, source_path, "a list of strings", type(value).__name__)
    for item in value:
        if not isinstance(item, str):
            raise _invalid(
                label, source_path, "a list of strings", f"a list containing {type(item).__name__}"
            )
    return value


def _validate_plugin_options(
    plugin_name: str,
    options: dict[str, Any],
    source_path: Path | None,
    *,
    layer: Literal["shipped", "org", "repo"] = "repo",
) -> None:
    """Check ``[plugins.<plugin_name>]`` against the plugin's ``config_schema()``.

    Values that do not match the declared type, range, or choices raise
    ``ZeppelinConfigError``. An unknown key raises too, except in the org
    layer: one org file is shared by repositories pinned to different
    Zeppelin versions, so an option added for a newer version is logged and
    removed from *options* instead of failing every older pipeline. A plugin
    that is not registered
    (an optional dependency is missing, or the name is wrong) or that declares
    no schema cannot be checked, and its options are left as they are.
    """
    from zeppelin.plugins.base import discover_plugins, registry

    discover_plugins()
    schema = registry.option_schema(plugin_name)
    if schema is None:
        return
    by_key = {option.key: option for option in schema}
    unknown = sorted(
        key
        for key in options
        if key not in by_key and (plugin_name, key) not in _PLUGIN_OPTION_ALIASES
    )
    if unknown and layer == "org":
        logger.warning(
            "Ignoring unknown key(s) in [plugins.%s] section of %s: %s "
            "(not options of this Zeppelin version)",
            plugin_name,
            source_path,
            ", ".join(unknown),
        )
        for key in unknown:
            del options[key]
    elif unknown:
        raise ZeppelinConfigError(
            f"Unknown key(s) in [plugins.{plugin_name}] section of {source_path}: "
            f"{', '.join(unknown)}"
        )
    for key, value in options.items():
        option = by_key[_PLUGIN_OPTION_ALIASES.get((plugin_name, key), key)]
        _check_plugin_option(option, value, f"[plugins.{plugin_name}] {key}", source_path)


def _check_plugin_option(
    option: "ConfigOption", value: Any, label: str, source_path: Path | None
) -> None:
    match option.type:
        case "bool":
            _require_bool(value, label, source_path)
        case "int" | "float":
            expected = "an integer" if option.type == "int" else "a number"
            if not _is_number(value) or (option.type == "int" and not isinstance(value, int)):
                raise _invalid(label, source_path, expected, type(value).__name__)
            if option.type == "float":
                _require_number(value, label, source_path)
            # Written as "not >=" so that NaN fails both bounds.
            if option.min is not None and not value >= option.min:
                raise _invalid(label, source_path, f"{expected} >= {option.min}", repr(value))
            if option.max is not None and not value <= option.max:
                raise _invalid(label, source_path, f"{expected} <= {option.max}", repr(value))
        case "str":
            if not isinstance(value, str):
                raise _invalid(label, source_path, "a string", type(value).__name__)
            if option.choices is not None and value not in option.choices:
                raise _invalid(
                    label, source_path, f"one of {', '.join(option.choices)}", repr(value)
                )
        case "list[str]":
            _require_str_list(value, label, source_path)
        case "detectors":
            names = _require_str_list(value, label, source_path)
            if option.choices is not None:
                unknown = [name for name in names if name not in option.choices]
                if unknown:
                    raise ZeppelinConfigError(
                        f"Invalid value for {label} in {source_path}: unknown "
                        f"detector(s) {', '.join(unknown)}; valid: {', '.join(option.choices)}"
                    )


# ---------------------------------------------------------------------------
# Saving the repository layer (``save_repo_config``)
# ---------------------------------------------------------------------------
#
# The TUI settings screen edits the *merged* configuration (built-in defaults,
# optional org layer, repository ``.zeppelin.toml``). Saving must write back
# only what belongs to the repository layer, otherwise org values get pinned in
# the repository file: later org changes stop reaching it, and additive lists
# are contributed twice. The functions below decide that per merge kind,
# against the *inherited* configuration (``load_inherited_config``: defaults
# plus org, no repository layer) and the repository file as it is on disk.

# Top-level keys and tables of ``.zeppelin.toml`` whose content a save manages.
# Every other key in an existing file is carried over verbatim.
_MANAGED_TOP_LEVEL_KEYS = ("exclude_paths", "scan_history", "use_default_excludes", "cache")
_MANAGED_TABLES = ("thresholds", "context_adjustment", "plugins")
_THRESHOLD_FIELDS = ("high", "medium", "low")

# Top-level ``false_positive_hints`` is a shorthand the loader fans out into
# these additive plugin fields (see ``_apply_toml``).
_HINT_SHORTHAND_TARGETS = frozenset(
    {("presidio_pii", "false_positive_hints"), ("structured_pii", "false_positive_hints")}
)

_MISSING: Any = object()


def _table(value: Any) -> dict[str, Any]:
    """*value* if it is a TOML table, else an empty dict."""
    return value if isinstance(value, dict) else {}


def _string_list(value: Any) -> list[Any]:
    """*value* if it is a list, else an empty list."""
    return value if isinstance(value, list) else []


def _override_belongs_to_repo(current: Any, inherited: Any, file_value: Any = _MISSING) -> bool:
    """Whether an overriding (non-additive) value must be written to the repo file.

    *file_value* is what the repository file on disk says for the key
    (``_MISSING`` when it does not set it).

    - The file sets the key and the screen still has that value: the user did
      not touch it, so it is kept, whatever it equals. An explicit repo value
      can be the only thing holding an org value out (also when it equals the
      built-in default), and dropping it would change the effective config.
    - Otherwise the value is written only when it differs from what the
      repository inherits. A value the user changed to equal the inherited one
      removes the override, so later org changes reach the repository again.
    """
    if file_value is not _MISSING and current == file_value:
        return True
    return current != inherited


def _repo_list_entries(
    current: list[Any],
    inherited: list[Any],
    explicit: list[Any],
    covered: frozenset[Any] | set[Any] = frozenset(),
) -> list[Any]:
    """The repository's own entries of an additive list.

    Additive lists accumulate across layers, so the repository contributes the
    current entries the inherited layers did not, plus any entry its file
    already lists explicitly (an explicit repo entry that the org also lists
    survives). *covered* entries are contributed by another repo key that is
    preserved as-is (the top-level ``false_positive_hints`` shorthand) and are
    not repeated. Order follows *current*.
    """
    inherited_set = set(inherited)
    explicit_set = set(explicit)
    out: list[Any] = []
    for entry in current:
        if entry in out:
            continue
        if entry in explicit_set or (entry not in inherited_set and entry not in covered):
            out.append(entry)
    return out


def _detectors_all_value(opt: "ConfigOption", file_value: Any) -> Any:
    """The screen's "all detectors" (``None``) as the file would spell it.

    A file list that already enables every detector (for example one an
    earlier save wrote to override an org restriction) means the same as
    "all". Returning it lets the untouched-value rule keep the list; turning
    it into ``None`` would drop it, and an org restriction would come back.
    """
    if isinstance(file_value, list) and set(opt.choices or []) <= set(file_value):
        return file_value
    return None


def _config_to_toml_dict(
    config: ZeppelinConfig,
    plugin_schemas: dict[str, list["ConfigOption"]],
    *,
    inherited: ZeppelinConfig | None = None,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the repository-layer values of *config* as a TOML-writable dict.

    *inherited* is the configuration the repository inherits (built-in
    defaults plus the org layer, see ``load_inherited_config``); ``None``
    means built-in defaults only. *existing* is the repository
    ``.zeppelin.toml`` as parsed from disk, used to recognise values the
    repository set explicitly. Rules per merge kind:

    - Overriding values (global scalars, thresholds, context adjustment,
      ``plugins.enabled``, plugin options): see ``_override_belongs_to_repo``.
    - Additive lists (``exclude_paths`` and the plugin fields in
      ``_ADDITIVE_LIST_FIELDS``): see ``_repo_list_entries``. For a field in
      ``config.repo_list_entries`` (``presidio_pii.technical_terms``) the
      repository's entries are those tracked entries plus any entry of the
      merged list that no inherited layer provides.
    - A ``None`` option value (other than "all detectors") is never written:
      TOML has no null, so the key is left out and the inherited value applies.

    Only keys this screen manages are returned; ``_merge_into_existing``
    carries the rest of the existing file over.
    """
    from zeppelin.plugins.base import registry

    builtin = ZeppelinConfig()
    base = inherited if inherited is not None else builtin
    existing = existing or {}
    out: dict[str, Any] = {}

    # --- top level ---
    exclude = _repo_list_entries(
        config.exclude_paths, base.exclude_paths, _string_list(existing.get("exclude_paths"))
    )
    if exclude:
        out["exclude_paths"] = exclude
    for name in ("scan_history", "use_default_excludes", "cache"):
        current = getattr(config, name)
        if _override_belongs_to_repo(current, getattr(base, name), existing.get(name, _MISSING)):
            out[name] = current

    # --- thresholds ---
    existing_thr = _table(existing.get("thresholds"))
    thr: dict[str, Any] = {}
    for name in _THRESHOLD_FIELDS:
        current = getattr(config.thresholds, name)
        if _override_belongs_to_repo(
            current, getattr(base.thresholds, name), existing_thr.get(name, _MISSING)
        ):
            thr[name] = current
    if thr:
        out["thresholds"] = thr

    # --- context_adjustment (3 toggles edited here, numeric values hand-edited) ---
    existing_ca = _table(existing.get("context_adjustment"))
    ca: dict[str, Any] = {}
    for f in fields(ContextAdjustmentConfig):
        current = getattr(config.context_adjustment, f.name)
        if _override_belongs_to_repo(
            current,
            getattr(base.context_adjustment, f.name),
            existing_ca.get(f.name, _MISSING),
        ):
            ca[f.name] = current
    if ca:
        out["context_adjustment"] = ca

    # --- plugins ---
    existing_plugins = _table(existing.get("plugins"))
    plugins_section: dict[str, Any] = {}

    # ``None`` means "the default-enabled set"; compare as sets.
    def _enabled_set(value: list[str] | None) -> set[str]:
        return set(registry.default_names) if value is None else set(value)

    current_enabled = _enabled_set(config.plugins_enabled)
    file_enabled = existing_plugins.get("enabled", _MISSING)
    if _override_belongs_to_repo(
        current_enabled,
        _enabled_set(base.plugins_enabled),
        set(file_enabled) if isinstance(file_enabled, list) else file_enabled,
    ):
        # An unchanged set keeps the file's own spelling (order) of the list.
        unchanged = isinstance(file_enabled, list) and set(file_enabled) == current_enabled
        plugins_section["enabled"] = file_enabled if unchanged else sorted(current_enabled)

    covered_hints = frozenset(_string_list(existing.get("false_positive_hints")))
    for plugin_name in sorted(set(plugin_schemas) | set(config.plugin_configs)):
        schema = {opt.key: opt for opt in plugin_schemas.get(plugin_name, [])}
        pconf = config.plugin_configs.get(plugin_name, {})
        bconf = base.plugin_configs.get(plugin_name, {})
        rconf = _table(existing_plugins.get(plugin_name))
        section: dict[str, Any] = {}
        # Schema keys first (stable order), then hand-edited keys.
        for key in [*schema, *(k for k in pconf if k not in schema)]:
            if (plugin_name, key) in TRUSTED_LAYER_ONLY_OPTIONS:
                continue
            default = schema[key].default if key in schema else _MISSING
            current = pconf.get(key, default)
            if current is _MISSING:
                continue
            inherited_value = bconf.get(key, default)
            file_value = rconf.get(key, _MISSING)
            if (plugin_name, key) in _ADDITIVE_LIST_FIELDS and isinstance(current, list):
                covered = covered_hints if (plugin_name, key) in _HINT_SHORTHAND_TARGETS else set()
                # A tracked field's repository entries are known; the merged
                # list cannot tell a repo entry from an inherited one. An
                # effective entry in no layer can only be the caller's own
                # addition, so it is written too rather than lost.
                own = config.repo_list_entries.get((plugin_name, key))
                if own is not None:
                    inherited_set = set(_string_list(inherited_value))
                    own_set = set(own)
                    current = [
                        *own,
                        *(e for e in current if e not in own_set and e not in inherited_set),
                    ]
                entries = _repo_list_entries(
                    current,
                    _string_list(inherited_value),
                    _string_list(file_value),
                    covered,
                )
                if entries:
                    section[key] = entries
                continue
            opt = schema.get(key)
            if current is None and opt is not None and opt.type == "detectors":
                current = _detectors_all_value(opt, file_value)
            if current is None and (opt is None or opt.type != "detectors"):
                # TOML has no null: the only way to say "unset" is no key.
                continue
            if _override_belongs_to_repo(current, inherited_value, file_value):
                if current is None and opt is not None and opt.type == "detectors":
                    # ``None`` means "all detectors" and cannot be written to
                    # TOML; it is written here only to override an inherited
                    # restriction, so spell "all" out as the full choice list.
                    current = list(opt.choices or [])
                section[key] = current
        if section:
            plugins_section[plugin_name] = section

    if plugins_section:
        out["plugins"] = plugins_section

    return out


def _merge_into_existing(
    existing: dict[str, Any],
    managed: dict[str, Any],
    plugin_schemas: dict[str, list["ConfigOption"]],
) -> dict[str, Any]:
    """Combine *managed* (from ``_config_to_toml_dict``) with the existing repo file.

    Keys the screen does not manage (``[tui]``, the ``false_positive_hints``
    shorthand, unknown keys) are kept verbatim, as are unknown keys inside
    ``[thresholds]`` and ``[context_adjustment]``, non-table entries under
    ``[plugins]``, and tables for plugins that have no schema and that
    *managed* does not mention. Everything the screen manages is replaced by
    *managed*: a managed key absent from it is removed from the file.
    """
    doc: dict[str, Any] = {
        key: value
        for key, value in existing.items()
        if key not in _MANAGED_TOP_LEVEL_KEYS and key not in _MANAGED_TABLES
    }
    for key in _MANAGED_TOP_LEVEL_KEYS:
        if key in managed:
            doc[key] = managed[key]

    known_fields = {
        "thresholds": set(_THRESHOLD_FIELDS),
        "context_adjustment": {f.name for f in fields(ContextAdjustmentConfig)},
    }
    for table, known in known_fields.items():
        merged = {k: v for k, v in _table(existing.get(table)).items() if k not in known}
        merged.update(managed.get(table, {}))
        if merged:
            doc[table] = merged

    managed_plugins = managed.get("plugins", {})
    plugins: dict[str, Any] = {}
    for name, value in _table(existing.get("plugins")).items():
        if name == "enabled" or name in managed_plugins:
            continue
        if not isinstance(value, dict) or name not in plugin_schemas:
            plugins[name] = value
    plugins.update(managed_plugins)
    if plugins:
        doc["plugins"] = plugins

    return doc


def _overwrite(path: Path, data: bytes) -> None:
    """Write *data* over the file at *path* in place, then cut it to that length."""
    with open(path, "r+b", buffering=0) as f:
        view = memoryview(data)
        while view:
            view = view[f.write(view) :]
        f.truncate()
        os.fsync(f.fileno())


def _write_settings_file(path: Path, data: bytes) -> None:
    """Write the already-serialised *data* to the settings file at *path*.

    - A symlink is followed: the real file is updated and the link is kept,
      so a ``.zeppelin.toml`` that points at a shared file keeps doing so.
    - An existing file that is not writable is refused with
      ``PermissionError``, as an in-place write would be.
    - A file with more than one hard link is written in place, so every
      name sees the new content (replacing it would silently detach this
      name from the others). The old bytes are kept in memory and written
      back if the write fails part-way. That restore is best effort: it can
      itself fail (for example on a full disk), and a reader can see the
      partial content while it runs.
    - Otherwise the content goes to a temporary file next to the real file,
      which then replaces it atomically: readers see the old file or the
      complete new one, and a failure leaves the old file untouched. The
      temporary file is created with ``open(..., "xb")`` (umask-derived
      mode); an existing file's mode is copied over.
    """
    target = Path(os.path.realpath(path))
    if target.exists():
        if not os.access(target, os.W_OK):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        if target.is_file() and os.stat(target).st_nlink > 1:
            old = target.read_bytes()
            try:
                _overwrite(target, data)
            except BaseException:
                with contextlib.suppress(OSError):
                    _overwrite(target, old)
                raise
            return
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if target.exists():
            shutil.copymode(target, tmp)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _uncleared_inherited_entries(
    config: ZeppelinConfig,
    inherited: ZeppelinConfig,
    existing: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Additive-list entries the user removed that a save does not remove.

    Additive lists only ever grow across layers, so a deleted entry comes back
    on the next load when another source still contributes it. Two sources,
    reported separately because the fix differs:

    - *inherited*: contributed by the org layer or the shipped defaults. The
      repository file cannot remove these at all.
    - *shorthand*: contributed only by this file's own top-level
      ``false_positive_hints``, which the screen preserves as-is. Removing
      them from that key in this file works.

    Each entry is ``"<field>: <entry>"`` (shorthand entries name the plugin
    field the user edited). ``presidio_pii.technical_terms`` is skipped: its
    editor shows inherited entries read-only and edits only the repository's
    own entries, so no inherited entry can be removed there.
    """
    lost: list[str] = []
    lost_shorthand: list[str] = []
    for entry in inherited.exclude_paths:
        if entry not in config.exclude_paths:
            lost.append(f"exclude_paths: {entry}")
    shorthand = _string_list(existing.get("false_positive_hints"))
    for plugin_name, key in sorted(_ADDITIVE_LIST_FIELDS):
        if (plugin_name, key) == ("presidio_pii", "technical_terms"):
            continue
        # A list editor that empties a list removes the key, so a missing key
        # means "no entries" here.
        current = config.plugin_configs.get(plugin_name, {}).get(key, [])
        if not isinstance(current, list):
            continue
        sources = _string_list(inherited.plugin_configs.get(plugin_name, {}).get(key))
        for entry in dict.fromkeys(sources):
            if entry not in current:
                lost.append(f"{plugin_name}.{key}: {entry}")
        if (plugin_name, key) in _HINT_SHORTHAND_TARGETS:
            for entry in dict.fromkeys(shorthand):
                if entry not in current and entry not in sources:
                    lost_shorthand.append(f"{plugin_name}.{key}: {entry}")
    return lost, lost_shorthand


def _has_org_layer(org_config_dir: Path | None) -> bool:
    """Whether this session loaded an org layer (as ``load_inherited_config`` does)."""
    return org_config_dir is not None and (org_config_dir / ".zeppelin.toml").is_file()


def _order_like(doc: dict[str, Any], existing: dict[str, Any]) -> dict[str, Any]:
    """*doc* with the key order of *existing*, at every table level.

    Keys the existing file already has keep their place; new keys follow in
    *doc*'s own order. A save therefore never reorders a hand-written file.
    """
    ordered: dict[str, Any] = {}
    for key in [*(k for k in existing if k in doc), *(k for k in doc if k not in existing)]:
        value = doc[key]
        old = existing.get(key)
        if isinstance(value, dict) and isinstance(old, dict):
            value = _order_like(value, old)
        ordered[key] = value
    return ordered


def _overriding_values(doc: dict[str, Any]) -> dict[str, Any]:
    """Every overriding (non-additive) value in a ``.zeppelin.toml`` document, by dotted key."""
    out: dict[str, Any] = {
        k: doc[k] for k in ("scan_history", "use_default_excludes", "cache") if k in doc
    }
    for table in ("thresholds", "context_adjustment"):
        for key, value in _table(doc.get(table)).items():
            out[f"{table}.{key}"] = value
    for name, value in _table(doc.get("plugins")).items():
        if name == "enabled":
            out["plugins.enabled"] = sorted(value) if isinstance(value, list) else value
        elif isinstance(value, dict):
            for key, option in value.items():
                if (name, key) not in _ADDITIVE_LIST_FIELDS:
                    out[f"plugins.{name}.{key}"] = option
    return out


def _new_org_overrides(
    existing: dict[str, Any], doc: dict[str, Any], org_raw: dict[str, Any]
) -> list[str]:
    """Keys that override the org file's value after this save and did not before.

    A repository value overrides the org value for the same key; when a save
    starts such an override the user is told, because the org value stops
    applying to this repository. Changing an existing override is not
    reported again.
    """
    import json

    before, after, org = (_overriding_values(d) for d in (existing, doc, org_raw))
    return [
        f"{key} = {json.dumps(value)} (org: {json.dumps(org[key])})"
        for key, value in after.items()
        if key in org and value != org[key] and (key not in before or before[key] == org[key])
    ]


def _removed_repo_overrides(existing: dict[str, Any], doc: dict[str, Any]) -> list[str]:
    """Overriding keys the repository file sets that the new content *doc* drops.

    Each entry is the key's dotted path (``thresholds.low``,
    ``plugins.infrastructure.flag_common_defaults``). Additive lists are not
    listed: their entries are reported by the list-specific notifications.
    """
    removed: list[str] = []
    for key in ("scan_history", "use_default_excludes", "cache"):
        if key in existing and key not in doc:
            removed.append(key)
    known_fields = {
        "thresholds": _THRESHOLD_FIELDS,
        "context_adjustment": tuple(f.name for f in fields(ContextAdjustmentConfig)),
    }
    for table, known in known_fields.items():
        old, new = _table(existing.get(table)), _table(doc.get(table))
        removed.extend(f"{table}.{k}" for k in old if k in known and k not in new)
    old_plugins, new_plugins = _table(existing.get("plugins")), _table(doc.get("plugins"))
    if "enabled" in old_plugins and "enabled" not in new_plugins:
        removed.append("plugins.enabled")
    for name, table_value in old_plugins.items():
        if name == "enabled" or not isinstance(table_value, dict):
            continue
        new_table = _table(new_plugins.get(name))
        removed.extend(
            f"plugins.{name}.{k}"
            for k in table_value
            if (name, k) not in _ADDITIVE_LIST_FIELDS and k not in new_table
        )
    return removed


def _inherited_additions(
    config: ZeppelinConfig,
    original: ZeppelinConfig,
    inherited: ZeppelinConfig,
    existing: dict[str, Any],
) -> list[str]:
    """Additive-list entries the user added that the inherited layers already provide.

    Such an entry is not written (it would only duplicate the inherited one)
    and still applies. *original* is the screen's config at load or last
    save; an entry counts as added when the list now holds it more often than
    then. For a field in ``repo_list_entries`` the repository's own entries
    are compared, not the merged list. Each entry is ``"<field>: <entry>"``.
    """
    file_plugins = _table(existing.get("plugins"))

    def _own(cfg: ZeppelinConfig, plugin_name: str, key: str) -> Any:
        if (plugin_name, key) in config.repo_list_entries:
            return cfg.repo_list_entries.get((plugin_name, key), [])
        return cfg.plugin_configs.get(plugin_name, {}).get(key, [])

    fields: list[tuple[str, Any, Any, Any, Any]] = [
        (
            "exclude_paths",
            config.exclude_paths,
            original.exclude_paths,
            inherited.exclude_paths,
            existing.get("exclude_paths"),
        )
    ]
    for plugin_name, key in sorted(_ADDITIVE_LIST_FIELDS):
        fields.append(
            (
                f"{plugin_name}.{key}",
                _own(config, plugin_name, key),
                _own(original, plugin_name, key),
                inherited.plugin_configs.get(plugin_name, {}).get(key),
                _table(file_plugins.get(plugin_name)).get(key),
            )
        )
    found: list[str] = []
    for label, current, before, from_inherited, explicit in fields:
        if not isinstance(current, list):
            continue
        before = _string_list(before)
        sources = set(_string_list(from_inherited))
        explicit_set = set(_string_list(explicit))
        for entry in dict.fromkeys(current):
            if entry not in sources or entry in explicit_set:
                continue
            if current.count(entry) > before.count(entry):
                found.append(f"{label}: {entry}")
    return found


@dataclass(frozen=True, slots=True)
class RepoConfigSave:
    """The outcome of :func:`save_repo_config`: the file written and what to tell the user.

    Every list holds ``"<field>: <entry>"`` strings or dotted key paths, ready
    to show; see the helper each comes from.
    """

    path: Path
    # Overriding keys the file set that the save removed (``_removed_repo_overrides``).
    removed: list[str]
    # Added entries not written because an inherited layer provides them.
    added_inherited: list[str]
    # Deleted entries that still apply (``_uncleared_inherited_entries``).
    uncleared: list[str]
    from_shorthand: list[str]
    # Whether the save compared against an org layer, not only built-in defaults.
    has_org: bool
    # Keys this save made differ from the org file's value, as
    # ``"<key> = <value> (org: <value>)"`` (``_new_org_overrides``).
    org_overrides: list[str] = field(default_factory=list)
    # The repository entries written for each field in ``repo_list_entries``,
    # what a reload records; a caller keeping the config should adopt them.
    repo_list_entries: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    # What the saved repository layer narrows (``repo_scan_narrowing``); likewise.
    repo_narrowing: "RepoNarrowing" = field(default_factory=lambda: NO_REPO_NARROWING)


def save_repo_config(
    project_root: Path,
    config: ZeppelinConfig,
    plugin_schemas: dict[str, list["ConfigOption"]],
    *,
    org_config_dir: Path | None = None,
    original: ZeppelinConfig | None = None,
) -> RepoConfigSave:
    """Write the repository-layer values of *config* to ``<project_root>/.zeppelin.toml``.

    *config* is the merged configuration a user edited, loaded with
    *org_config_dir*; *original* is the same configuration before the edits
    (used only to report added entries an inherited layer already provides).
    Keys the save does not manage are carried over from the existing file.
    The whole document is serialised before the file is touched and then
    replaces it atomically (see ``_write_settings_file``), so a failure at any
    point leaves the existing file as it was; a hard-linked file is written in
    place and restored best effort.

    Raises:
        ZeppelinConfigError: the existing repository file cannot be read or
            parsed, or the org configuration is invalid. Nothing is written.
        ModuleNotFoundError: ``tomli_w`` (the ``tui`` extra) is not installed.
        Exception: serialising or writing failed (for example ``TypeError``
            for a value TOML cannot represent, ``OSError`` from the disk).
            The existing file is unchanged.
    """
    import tomli_w

    path = project_root / ".zeppelin.toml"
    # Refuse rather than treat an unparseable file as empty: that would
    # overwrite its content.
    try:
        existing = _load_toml_file(path, "") or {}
    except ZeppelinConfigError as exc:
        raise ZeppelinConfigError(f"{exc}. Fix the file, then save again.") from exc

    inherited = load_inherited_config(org_config_dir)
    managed = _config_to_toml_dict(config, plugin_schemas, inherited=inherited, existing=existing)
    doc = _order_like(_merge_into_existing(existing, managed, plugin_schemas), existing)
    _write_settings_file(path, tomli_w.dumps(doc).encode("utf-8"))

    org_raw: dict[str, Any] = {}
    if org_config_dir is not None and _has_org_layer(org_config_dir):
        org_raw = _load_toml_file(org_config_dir / ".zeppelin.toml", "org config ") or {}
    written_plugins = _table(doc.get("plugins"))
    uncleared, from_shorthand = _uncleared_inherited_entries(config, inherited, existing)
    return RepoConfigSave(
        path=path,
        removed=_removed_repo_overrides(existing, doc),
        added_inherited=_inherited_additions(
            config, original if original is not None else config, inherited, existing
        ),
        uncleared=uncleared,
        from_shorthand=from_shorthand,
        has_org=_has_org_layer(org_config_dir),
        org_overrides=_new_org_overrides(existing, doc, org_raw),
        repo_list_entries={
            (name, key): list(_string_list(_table(written_plugins.get(name)).get(key)))
            for name, key in _REPO_TRACKED_LIST_FIELDS
        },
        repo_narrowing=repo_scan_narrowing(config, inherited),
    )
