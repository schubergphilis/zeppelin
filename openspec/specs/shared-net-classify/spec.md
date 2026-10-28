# Net Classify

## Purpose

Classifies network hosts (IP addresses and hostnames) into categories — LOCALHOST, PRIVATE, INTERNAL, PUBLIC, or UNKNOWN — so that scanning plugins can make consistent decisions about whether a host represents sensitive infrastructure.

## Requirements

### Requirement: host-classification

The system SHALL classify a given host string into exactly one of: LOCALHOST, PRIVATE, INTERNAL, PUBLIC, or UNKNOWN.

The system SHALL evaluate classification rules in this order: localhost detection, then IP address path (excluded, private, public), then hostname path (internal suffix, public), then UNKNOWN as the fallback.

The system SHALL strip leading and trailing whitespace from the host before classification.

#### Scenario: localhost wins over all other classifications

- GIVEN the host `127.0.0.1`
- WHEN the host is classified
- THEN the result is LOCALHOST

#### Scenario: private IP after localhost check

- GIVEN the host `10.5.6.7`
- WHEN the host is classified
- THEN the result is PRIVATE

#### Scenario: excluded non-routable IP classified as localhost

- GIVEN the host `169.254.1.1`
- WHEN the host is classified
- THEN the result is LOCALHOST

#### Scenario: public IP after private check

- GIVEN the host `93.184.216.34`
- WHEN the host is classified
- THEN the result is PUBLIC

#### Scenario: internal hostname after IP checks

- GIVEN the host `db.corp`
- WHEN the host is classified
- THEN the result is INTERNAL

#### Scenario: public hostname with dots

- GIVEN the host `api.github.com`
- WHEN the host is classified
- THEN the result is PUBLIC

#### Scenario: bare word without dots

- GIVEN the host `singleword`
- WHEN the host is classified
- THEN the result is UNKNOWN

#### Scenario: empty or whitespace-only input

- GIVEN the host `   `
- WHEN the host is classified
- THEN the result is UNKNOWN

#### Scenario: whitespace is stripped before classification

- GIVEN the host `  10.5.6.7  `
- WHEN the host is classified
- THEN the result is PRIVATE

#### Scenario: IPv6 non-loopback classified as public

- GIVEN the host `2001:db8::1`
- WHEN the host is classified
- THEN the result is PUBLIC

### Requirement: localhost-detection

The system SHALL recognize `localhost` and `localhost.localdomain` as localhost, case-insensitively.

The system SHALL recognize the entire 127.0.0.0/8 IPv4 loopback range as localhost.

The system SHALL recognize `::1` (IPv6 loopback) and `0.0.0.0` as localhost.

#### Scenario: named localhost variants

- GIVEN the host `localhost.localdomain`
- WHEN checked for localhost
- THEN the result is true

#### Scenario: case insensitivity

- GIVEN the host `LOCALHOST`
- WHEN checked for localhost
- THEN the result is true

#### Scenario: full loopback range

- GIVEN the host `127.255.255.255`
- WHEN checked for localhost
- THEN the result is true

#### Scenario: IPv6 loopback

- GIVEN the host `::1`
- WHEN checked for localhost
- THEN the result is true

#### Scenario: non-localhost addresses are rejected

- GIVEN the host `10.0.0.1`
- WHEN checked for localhost
- THEN the result is false

### Requirement: private-ip-detection

The system SHALL recognize RFC 1918 private address ranges: 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16.

The system SHALL NOT classify loopback addresses (127.0.0.0/8) as private.

#### Scenario: each RFC 1918 range

- GIVEN the hosts `10.0.0.1`, `172.16.0.1`, `192.168.0.1`
- WHEN each is checked for private IP
- THEN the result is true for all three

#### Scenario: boundary just outside 172.16.0.0/12

- GIVEN the host `172.32.0.1`
- WHEN checked for private IP
- THEN the result is false

#### Scenario: loopback is not private

- GIVEN the host `127.0.0.1`
- WHEN checked for private IP
- THEN the result is false

#### Scenario: unparseable input

- GIVEN the host `not-an-ip`
- WHEN checked for private IP
- THEN the result is false

### Requirement: excluded-ip-detection

The system SHALL exclude loopback (127.0.0.0/8), link-local (169.254.0.0/16), broadcast (255.255.255.255), unspecified (0.0.0.0), RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), and IETF Protocol Assignments (192.0.0.0/24) from infrastructure findings.

The system SHALL treat unparseable input as excluded (fail-closed).

#### Scenario: documentation range excluded

- GIVEN the host `198.51.100.50`
- WHEN checked for excluded IP
- THEN the result is true

#### Scenario: link-local excluded

- GIVEN the host `169.254.0.1`
- WHEN checked for excluded IP
- THEN the result is true

#### Scenario: private and public IPs are not excluded

- GIVEN the hosts `10.0.0.1` and `8.8.8.8`
- WHEN each is checked for excluded IP
- THEN the result is false for both

#### Scenario: fail-closed on garbage input

- GIVEN the host `garbage`
- WHEN checked for excluded IP
- THEN the result is true

### Requirement: well-known-public-ip

The system SHALL recognize well-known public DNS resolvers (including Google DNS, Cloudflare DNS, Quad9, and OpenDNS) as well-known public IPs that do not represent organization-specific infrastructure.

#### Scenario: Google DNS recognized

- GIVEN the host `8.8.8.8`
- WHEN checked for well-known public IP
- THEN the result is true

#### Scenario: arbitrary public IP not recognized

- GIVEN the host `13.84.33.231`
- WHEN checked for well-known public IP
- THEN the result is false

### Requirement: multicast-and-reserved

The system SHALL recognize multicast (224.0.0.0/4) and reserved (240.0.0.0/4) ranges as non-routable infrastructure.

The system SHALL treat unparseable input as multicast/reserved (fail-closed).

#### Scenario: multicast range

- GIVEN the host `224.0.0.1`
- WHEN checked for multicast or reserved
- THEN the result is true

#### Scenario: reserved range

- GIVEN the host `240.0.0.1`
- WHEN checked for multicast or reserved
- THEN the result is true

#### Scenario: public IP is not multicast

- GIVEN the host `13.84.33.231`
- WHEN checked for multicast or reserved
- THEN the result is false

### Requirement: internal-hostname-detection

The system SHALL classify hostnames ending with `.internal`, `.local`, `.corp`, `.lan`, `.private`, `.intranet`, or `.svc.cluster.local` as internal, case-insensitively.

#### Scenario: Kubernetes service hostname

- GIVEN the host `redis.default.svc.cluster.local`
- WHEN checked for internal hostname
- THEN the result is true

#### Scenario: corporate hostname

- GIVEN the host `server01.corp.internal`
- WHEN checked for internal hostname
- THEN the result is true

#### Scenario: public hostname is not internal

- GIVEN the host `example.com`
- WHEN checked for internal hostname
- THEN the result is false

### Requirement: public-hostname-detection

The system SHALL classify hostnames containing at least one dot that do not match any internal suffix as PUBLIC.

#### Scenario: standard domain

- GIVEN the host `example.com`
- WHEN the host is classified
- THEN the result is PUBLIC

### Requirement: unknown-classification

The system SHALL classify bare words without dots, empty strings, and whitespace-only strings as UNKNOWN.

#### Scenario: bare word

- GIVEN the host `myserver`
- WHEN the host is classified
- THEN the result is UNKNOWN

#### Scenario: empty string

- GIVEN the host (empty string)
- WHEN the host is classified
- THEN the result is UNKNOWN
