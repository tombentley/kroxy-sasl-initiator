# Release checklist

Use this checklist before tagging a standalone release. It covers the acceptance criteria for the
first `0.1.0` bundle and the checks that must pass for later releases.

## 1. Preconditions

- [ ] Working tree is clean and the release commit is on the intended branch.
- [ ] Java 21 is the active JDK (`java -version`).
- [ ] Maven 3.9 or later is the active Maven (`mvn -version`).
- [ ] A Docker-compatible daemon is available for the packaged-proxy system tests.
- [ ] `CHANGELOG.md`, `README.md` and the version in every `pom.xml` are updated
      (`mvn versions:set -DnewVersion=<version> -DgenerateBackupPoms=false`).
- [ ] No credentials, KeyStores, password files or generated examples are tracked
      (`git status --short` and a secret scan of the staged tree).

## 2. Build and unit/integration tests

- [ ] `mvn verify`
- [ ] `mvn -Pspotbugs verify` (static analysis is opt-in)
- [ ] `mvn -Pdependency-analysis verify` (or `mvn dependency:analyze -DignoreNonCompile=true`).
      The ignored scopes are the runtime and test-only declarations supplied by the Kroxylicious
      proxy or the test harness. Investigate any remaining warning about compile-scope or
      provided-scope dependencies.
- [ ] Formatter, import order, license headers and Checkstyle are green. They run as part of
      `mvn verify`; to apply fixes use `mvn -Pformat verify`.
- [ ] `kroxylicious-sasl-initiation/src/test/java/.../ExampleConfigurationTest` passes, so every
      example YAML still parses through the production configuration records.

## 3. Packaged-proxy system tests

Docker is required. The tests are tagged `docker` and excluded from ordinary builds.

- [ ] `mvn -Psystem-tests -pl kroxylicious-sasl-initiation-system-tests -am -DskipUTs=true -Dfailsafe.excludedGroups= verify`
- [ ] The suite covers fixed `PLAIN`, fixed `SCRAM-SHA-256`, subject identities behind
      `SaslTermination`, mTLS, KIP-368 reauthentication, generic upstream failures and client SASL
      passthrough rejection. See `docs/system-tests.md` for the matrix.
- [ ] When Docker is not available in the release environment, record the fact and run the suite in
      CI (the nightly/manual `system-tests` workflow) before announcing the release.

## 4. Artifact inspection

- [ ] `mvn -pl kroxylicious-sasl-initiation-dist -am package` produces
      `kroxylicious-sasl-initiation-dist/target/sasl-initiation-<version>.zip`.
- [ ] `unzip -l` shows exactly the release layout:
      `classpath-plugins/sasl-initiation/`, a `bin/sasl-initiation-credential-tool` launcher and its
      shaded JAR, `examples/*.yaml`, `README.md` and `LICENSE`.
- [ ] The filter JAR contains
      `META-INF/services/io.kroxylicious.proxy.filter.FilterFactory`.
      The `verify-filter-jar-contents` Ant check enforces this at `verify`.
- [ ] The filter JAR contains no `io/kroxylicious/`, `org/apache/kafka/`,
      `com/fasterxml/jackson/`, `org/slf4j/` or `io/micrometer/` classes. The Ant check enforces this.
- [ ] The shaded CLI JAR contains picocli and the credential classes, and no Kroxylicious, Kafka,
      Jackson, SLF4J or Micrometer classes.

## 5. Install and smoke check

Use the packaged Kroxylicious 0.26.0 distribution and a throwaway working directory.

- [ ] Unpack the release ZIP and copy `classpath-plugins/sasl-initiation` into the distribution's
      `classpath-plugins/` directory.
- [ ] Copy the `bin/` contents into the distribution's `bin/` directory and run
      `bin/sasl-initiation-credential-tool --help`; it must print the command help and exit 0.
- [ ] Create a test store with the launcher, add a password credential, and list it:
      `create`, `add-password`, `list`. The store must be owner-only and the list output must not
      print the password.
- [ ] Start the proxy with an example configuration after replacing the placeholder KeyStore,
      password and broker addresses with local test values. The startup log must show the filter
      discovered and the credential store loaded; a client request must reach the broker or fail
      with the documented generic error if the broker is intentionally unavailable.
- [ ] Confirm that neither the proxy log nor the CLI output contains the store password or broker
      password.

## 6. Documentation and repository

- [ ] `README.md` describes the release ZIP layout, installation into `classpath-plugins/`, and the
      CLI launcher's use of the distribution `libs/` directory.
- [ ] `CHANGELOG.md` has an entry for the release version.
- [ ] `docs/examples/` contains validated fixed/subject, PLAIN/SCRAM/OAUTH, mTLS and routing YAML.
- [ ] License headers are present on Java, XML, YAML and properties files.
- [ ] No Maven Central or upstream Kroxylicious coordinates are published from the release commit
      without separate review.

## 7. Release

- [ ] Commit the release version with a sign-off (`git commit --signoff`).
- [ ] Tag `v<version>` and push the tag.
- [ ] Attach `sasl-initiation-<version>.zip` to the GitHub release.
- [ ] If publishing to Maven Central is approved, run the `Release` workflow with the release and
      next-development versions; otherwise omit the deploy step.
- [ ] Announce the release with the supported compatibility matrix and the security notes from
      `docs/security.md`.
