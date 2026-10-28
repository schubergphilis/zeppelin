## REMOVED Requirements

### Requirement: plugin-config-not-in-cache-key

This known limitation has been resolved. Plugin configuration is now included in the cache key as a SHA-256 hash of the effective config dict. Cache entries are invalidated automatically when plugin configuration changes — no version bump required.

See the main `pipeline/cache` spec for the updated `cache-key` requirement.
