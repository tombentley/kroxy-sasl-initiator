/*
 * Copyright Kroxylicious Authors.
 *
 * Licensed under the Apache Software License version 2.0, available at http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.tombentley.kroxylicious.filter.sasl.initiation.system;

import java.nio.file.Path;

/**
 * The proxy configuration used by the system tests.
 * <p>
 * The harness deliberately writes YAML rather than using the runtime configuration builders: the tests exercise the
 * packaged proxy with the same configuration surface that an operator uses.
 * </p>
 */
final class ProxyConfiguration {

    private final String mechanism;
    private final String identityMode;
    private final String identityKey;
    private final TestCredentials credentials;
    private Termination termination;
    private Tls tls;
    private boolean tlsSubject;

    private ProxyConfiguration(String mechanism, String identityMode, String identityKey, TestCredentials credentials) {
        this.mechanism = mechanism;
        this.identityMode = identityMode;
        this.identityKey = identityKey;
        this.credentials = credentials;
    }

    /**
     * Creates a fixed-identity configuration.
     *
     * @param mechanism the broker-facing SASL mechanism
     * @param key the credential lookup key
     * @param credentials the initiation credential store
     * @return the configuration
     */
    static ProxyConfiguration fixed(String mechanism, String key, TestCredentials credentials) {
        return new ProxyConfiguration(mechanism, "fixed", key, credentials);
    }

    /**
     * Creates a subject-identity configuration.
     *
     * @param mechanism the broker-facing SASL mechanism
     * @param credentials the initiation credential store
     * @return the configuration
     */
    static ProxyConfiguration subject(String mechanism, TestCredentials credentials) {
        return new ProxyConfiguration(mechanism, "subject", null, credentials);
    }

    /**
     * Adds a client-facing {@code SaslTermination} filter before the initiator.
     *
     * @param terminationCredentials the client SCRAM credential store
     * @param mechanism the client-facing SCRAM mechanism
     * @return this configuration
     */
    ProxyConfiguration withTermination(TerminationCredentials terminationCredentials, String mechanism) {
        this.termination = new Termination(terminationCredentials.storeFile(),
                terminationCredentials.storePasswordFile(), mechanism);
        return this;
    }

    /**
     * Adds a TLS gateway with mutual TLS client authentication.
     *
     * @param certificates the generated test certificates
     * @return this configuration
     */
    ProxyConfiguration withMutualTlsGateway(TestCertificates certificates) {
        this.tls = new Tls(certificates.serverKeyStore(),
                certificates.serverKeyStorePasswordFile(),
                certificates.serverTrustStore(),
                certificates.serverTrustStorePasswordFile());
        this.tlsSubject = true;
        return this;
    }

    /**
     * Renders the configuration as YAML.
     *
     * @param port the proxy bootstrap port
     * @param upstreamBootstrapServers the Kafka broker bootstrap address
     * @return the YAML document
     */
    String toYaml(int port, String upstreamBootstrapServers) {
        StringBuilder yaml = new StringBuilder();
        yaml.append("management:\n")
                .append("  endpoints:\n")
                .append("    prometheus: {}\n")
                .append("filterDefinitions:\n");
        if (termination != null) {
            appendTermination(yaml);
        }
        appendInitiation(yaml);
        yaml.append("clusterDefinitions:\n")
                .append("  - name: kafka\n")
                .append("    bootstrapServers: ").append(quote(upstreamBootstrapServers)).append('\n')
                .append("virtualClusters:\n")
                .append("  - name: demo\n")
                .append("    target:\n")
                .append("      cluster: kafka\n")
                .append("    filters:\n");
        if (termination != null) {
            yaml.append("      - sasl-termination\n");
        }
        yaml.append("      - sasl-initiation\n");
        if (tlsSubject) {
            appendSubjectBuilder(yaml);
        }
        yaml.append("    gateways:\n")
                .append("      - name: default\n")
                .append("        portIdentifiesNode:\n")
                .append("          bootstrapAddress: localhost:").append(port).append('\n');
        if (tls != null) {
            appendTls(yaml);
        }
        yaml.append("    logNetwork: false\n")
                .append("    logFrames: false\n");
        return yaml.toString();
    }

    private void appendTermination(StringBuilder yaml) {
        yaml.append("  - name: sasl-termination\n")
                .append("    type: SaslTermination\n")
                .append("    config:\n")
                .append("      mechanisms:\n")
                .append("        - mechanism: ").append(termination.mechanism()).append('\n')
                .append("          credentialStore: io.kroxylicious.scram.credentialstore.file.ScramCredentialFileService\n")
                .append("          credentialStoreConfig:\n")
                .append("            file: ").append(quote(termination.storeFile().toString())).append('\n')
                .append("            filePassword:\n")
                .append("              passwordFile: ").append(quote(termination.storePasswordFile().toString())).append('\n');
    }

    private void appendInitiation(StringBuilder yaml) {
        yaml.append("  - name: sasl-initiation\n")
                .append("    type: SaslInitiation\n")
                .append("    config:\n")
                .append("      mechanism: ").append(mechanism).append('\n')
                .append("      identity:\n")
                .append("        mode: ").append(identityMode).append('\n');
        if (identityKey != null) {
            yaml.append("        key: ").append(quote(identityKey)).append('\n');
        }
        yaml.append("      keyStore:\n")
                .append("        file: ").append(quote(credentials.storeFile().toString())).append('\n')
                .append("        filePassword:\n")
                .append("          passwordFile: ").append(quote(credentials.storePasswordFile().toString())).append('\n');
    }

    private static void appendSubjectBuilder(StringBuilder yaml) {
        yaml.append("    subjectBuilder:\n")
                .append("      type: DefaultTransportSubjectBuilderService\n")
                .append("      config:\n")
                .append("        addPrincipals:\n")
                .append("          - from: clientTlsSanDnsName\n")
                .append("            principalFactory: io.kroxylicious.proxy.authentication.UserFactory\n");
    }

    private void appendTls(StringBuilder yaml) {
        yaml.append("        tls:\n")
                .append("          key:\n")
                .append("            storeFile: ").append(quote(tls.keyStoreFile().toString())).append('\n')
                .append("            storePassword:\n")
                .append("              passwordFile: ").append(quote(tls.keyStorePasswordFile().toString())).append('\n')
                .append("            keyPassword:\n")
                .append("              passwordFile: ").append(quote(tls.keyStorePasswordFile().toString())).append('\n')
                .append("          trust:\n")
                .append("            storeFile: ").append(quote(tls.trustStoreFile().toString())).append('\n')
                .append("            storePassword:\n")
                .append("              passwordFile: ").append(quote(tls.trustStorePasswordFile().toString())).append('\n')
                .append("            trustOptions:\n")
                .append("              clientAuth: REQUIRED\n");
    }

    private static String quote(String value) {
        return "'" + value.replace("'", "''") + "'";
    }

    private record Termination(Path storeFile, Path storePasswordFile, String mechanism) {}

    private record Tls(Path keyStoreFile,
                       Path keyStorePasswordFile,
                       Path trustStoreFile,
                       Path trustStorePasswordFile) {}
}
