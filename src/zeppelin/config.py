"""Configuration system for Zeppelin.

Layered configuration: built-in defaults -> org .zeppelin.toml -> repo
.zeppelin.toml -> CLI overrides. Zero configuration is needed to get started.
"""

import copy
import logging
import math
import os
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from zeppelin import gitutil
from zeppelin.cache import CACHE_FILENAME

if TYPE_CHECKING:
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


class ZeppelinConfigError(Exception):
    """Raised for configuration errors (parse failures, invalid values)."""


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
    if raw is not None:
        _apply_toml_file(config, raw, layer="repo", source_path=config_path)

    config.thresholds.validate()
    return config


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
