## Context

The `scan` command already supports `--enable-plugin` and `--disable-plugin` flags with override-merge logic that applies CLI flags on top of configuration and defaults. The `ui` command currently only accepts `path` and `--org-config` options. See proposal.md for the motivation.

The existing plugin override logic in `scan()` (lines 266-284 in `src/zeppelin/cli.py`) performs:
1. Starts with config's `plugins_enabled` or registry defaults
2. Adds all `--enable-plugin` names to the base set
3. Removes all `--disable-plugin` names from the base set
4. Tracks removed names in `config.plugins_disabled_via_cli`

The `_launch_tui()` function (lines 952-984) currently loads config and passes it directly to `ZeppelinApp` without any CLI plugin overrides.

## Goals / Non-Goals

**Goals:**
- Add `--enable-plugin` and `--disable-plugin` options to the `ui` command
- Reuse the exact same override-merge logic as the `scan` command
- Populate `plugins_disabled_via_cli` for proper disabled-plugin surfacing in the TUI
- Maintain consistency between `scan` and `ui` command interfaces

**Non-Goals:**
- Change the Settings screen behavior (remains the persistent, in-session toggle mechanism)
- Modify the `interactive` command (it delegates to `_launch_tui`, so changes there cover both)
- Change plugin discovery or registry behavior
- Add new TUI screens or UI elements

## Decisions

### Decision: Extract shared helper function

The plugin override logic is extracted into a shared helper function `_apply_plugin_overrides()` that is called from both `scan()` and `_launch_tui()`. This ensures consistent behavior between the two commands and eliminates code duplication.

**Alternatives considered:**
- Duplicate the logic in both places - This would create maintenance burden and risk of divergence for security-relevant logic (which plugins run).

**Rationale:** The logic is straightforward (~15 lines) and the extraction is low-risk. Having a single source of truth for plugin override behavior is critical for a security tool.

### Decision: Apply overrides in `_launch_tui`

The `_launch_tui()` function calls the shared `_apply_plugin_overrides()` helper to apply plugin overrides. This covers both `ui` and `interactive` commands since they both delegate to `_launch_tui()`.

**Alternatives considered:**
- Add override logic to each command separately - This would duplicate code and create maintenance burden.

**Rationale:** Single point of change, covers both TUI commands, uses shared helper.

### Decision: Pass plugin flags through command signatures

The `ui` and `interactive` commands will accept `--enable-plugin` and `--disable-plugin` options and pass them through to `_launch_tui()`. This requires adding these parameters to three function signatures: `ui()`, `interactive()`, and `_launch_tui()`.

**Alternatives considered:**
- Use Click's context to store the plugin flags - This would avoid signature changes but makes the code less explicit and harder to test.
- Use global state - This is explicitly rejected as it violates the project's design principles.

**Rationale:** Explicit is better than implicit. Makes the data flow clear and testable.

## Risks / Trade-offs

No significant risks - the shared helper function eliminates code duplication.

**[Risk] Breaking existing TUI behavior** → Changes to `_launch_tui()` affect both `ui` and `interactive` commands.

**Mitigation:** The changes are additive (new optional parameters with default empty tuples) and only affect behavior when the new flags are used. Existing calls without these parameters will work unchanged.

**[Risk] Inconsistent help text** → The `ui` and `interactive` commands should have consistent help text for the new options.

**Mitigation:** Use the same help text as the `scan` command for these options.

## Migration Plan

1. Extract `_apply_plugin_overrides()` helper function
2. Add `--enable-plugin` and `--disable-plugin` options to `ui` and `interactive` commands
3. Add parameters to `_launch_tui()` function signature
4. Call `_apply_plugin_overrides()` from both `scan()` and `_launch_tui()`
5. Test that both commands work with and without the new flags
6. Verify that `plugins_disabled_via_cli` is properly populated for TUI surfacing

**Rollback strategy:** The changes are additive with default values, so reverting is simply removing the new code. No database migrations or configuration changes are required.

## Open Questions

None - the approach is straightforward and follows existing patterns in the codebase.
