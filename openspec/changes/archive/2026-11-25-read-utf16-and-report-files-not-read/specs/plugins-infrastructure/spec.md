## MODIFIED Requirements

### Requirement: plugin-configuration

The system SHALL accept `enabled_detectors` (list of detector IDs) to restrict which detectors are active. When unset, all detectors run.

The system SHALL accept `max_file_size` (integer, bytes) to skip files exceeding the limit. Default: 16,000,000 (16 MB).

The system SHALL accept `internal_domains` (list of glob strings) to enable the internal-domain detector.

The system SHALL accept `flag_common_defaults` (boolean, default false) to control whether common default IPs are flagged.

The system SHALL accept `flag_well_known_dns` (boolean, default false) to control whether well-known public DNS resolvers are flagged.

The system SHALL satisfy the ScannerPlugin protocol with name "infrastructure", a semver version, and categories [INFRASTRUCTURE].

The system SHALL skip binary files and files exceeding max_file_size without error.

The system SHALL produce no findings and no errors when given an empty file list.

The system SHALL produce findings with correct metadata: category INFRASTRUCTURE, plugin "infrastructure", non-empty file_path, non-null line_number, positive confidence.

The system SHALL expose a `config_schema()` classmethod returning ConfigOption descriptors for all five options.

The infrastructure plugin exposes five configuration options that control detection behavior. All are optional with sensible defaults.

#### Scenario: default configuration scans all detectors

- GIVEN configure({}) is called
- WHEN a file with infrastructure data is scanned
- THEN findings from all detector types are possible

#### Scenario: enabled_detectors restricts output

- GIVEN configure({"enabled_detectors": ["private-ip"]}) is called
- WHEN a file with both private IPs and AWS ARNs is scanned
- THEN only private-ip findings are produced

#### Scenario: internal_domains activates internal-domain detector

- GIVEN configure({"internal_domains": ["*.infra.example-corp.com"]}) is called
- WHEN a file with "db01.infra.example-corp.com" is scanned
- THEN an internal-domain finding is produced

#### Scenario: binary files produce no findings

- GIVEN a binary file (see `binary-detection` in `shared-fileutil`) that holds IP addresses
- WHEN the plugin scans it
- THEN no findings are produced

#### Scenario: text with a stray NUL byte is scanned

- GIVEN a text file with one NUL byte in front of an IP address
- WHEN the plugin scans it
- THEN the finding for the IP address is produced

#### Scenario: oversized files are skipped

- GIVEN max_file_size is set to 20 bytes and a file exceeds that
- WHEN the plugin scans it
- THEN no findings are produced

#### Boundary: protocol compliance

- name: "infrastructure"
- categories: [Category.INFRASTRUCTURE]
- Satisfies ScannerPlugin protocol (isinstance check)
