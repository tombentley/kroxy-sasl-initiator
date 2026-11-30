# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-30

The first standalone release of the Kroxylicious SASL initiation filter.

### Added

* A `SaslInitiation` filter plugin that authenticates the proxy to an upstream Kafka broker with
  `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` or `OAUTHBEARER`.
* Fixed/shared identity selection and subject-derived identity selection, including mTLS and
  `SaslTermination` composition.
* KIP-368 proactive reauthentication within the broker session window.
* Per-route SASL initiation placement for router-based virtual clusters.
* A dedicated PKCS12 credential store with versioned JSON entries, owner-only permission checks,
  secret wrappers and password-file support.
* A picocli credential management CLI with create, add, update, remove and list commands for
  password and OAuth client credentials.
* Micrometer metrics and structured logs for initiation, reauthentication and connection closure,
  with secret redaction.
* A release ZIP (`sasl-initiation-0.1.0.zip`) containing the plugin classpath directory, the shaded
  CLI launcher, validated example YAML files, README and LICENSE.
* Concept, configuration, deployment, security, operations, observability, migration and system-test
  documentation.

### Compatibility

* Java 21.
* Kroxylicious 0.26.0.
* Kafka clients 4.3.2; Kafka brokers 4.0 or later.
* SASL handshake v1 and SASL authenticate v1 or later.

### Notes

* There is no hot reload. Credential rotation requires a proxy restart or reconfiguration.
* `PLAIN` over `SASL_PLAINTEXT` exposes the broker password on the network; use TLS upstream.
* `SaslInitiation` must be the last filter on the connection's chain, closest to the broker.
* This release is not published to Maven Central from this commit. See `RELEASE-CHECKLIST.md` for
  the release procedure.
