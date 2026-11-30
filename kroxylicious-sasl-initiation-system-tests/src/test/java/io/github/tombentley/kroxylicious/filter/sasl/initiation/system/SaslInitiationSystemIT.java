/*
 * Copyright Kroxylicious Authors.
 *
 * Licensed under the Apache Software License version 2.0, available at http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.tombentley.kroxylicious.filter.sasl.initiation.system;

import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import org.apache.kafka.clients.CommonClientConfigs;
import org.apache.kafka.common.config.SaslConfigs;
import org.apache.kafka.common.config.SslConfigs;
import org.apache.kafka.common.message.DescribeClusterRequestData;
import org.apache.kafka.common.message.DescribeClusterResponseData;
import org.apache.kafka.common.message.SaslHandshakeRequestData;
import org.apache.kafka.common.message.SaslHandshakeResponseData;
import org.apache.kafka.common.protocol.ApiKeys;
import org.apache.kafka.common.protocol.Errors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.utility.DockerImageName;

import io.kroxylicious.testing.integration.Request;
import io.kroxylicious.testing.integration.Response;
import io.kroxylicious.testing.integration.client.KafkaClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * Black-box system tests for the packaged SASL initiation plugin.
 * <p>
 * Each test starts the released Kroxylicious distribution as a subprocess with the built plugin on its
 * {@code classpath-plugins} path, a CLI-generated PKCS12 store, and a Testcontainers Kafka broker with a
 * SASL_PLAINTEXT listener. The clients talk only to the proxy, never directly to the broker.
 * </p>
 * <p>
 * The tests are tagged {@code docker} and skipped unless Docker is available. The {@code system-tests} CI job
 * clears the default {@code docker} group exclusion so that this suite runs against the packaged proxy.
 * </p>
 */
@Tag("docker")
@EnabledIf(value = "isDockerAvailable", disabledReason = "Docker is required for the packaged-proxy system tests")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Timeout(value = 15, unit = TimeUnit.MINUTES)
class SaslInitiationSystemIT {

    private static final String STORE_PASSWORD = "system-test-store-password";
    private static final String TERMINATION_STORE_PASSWORD = "system-test-termination-store-password";
    private static final String TLS_PASSWORD = "system-test-tls-password";
    private static final String SUBJECT = "proxy-service";
    private static final String PLAIN_MECHANISM = "PLAIN";
    private static final String SCRAM_MECHANISM = "SCRAM-SHA-256";
    private static final String SCRAM_512_MECHANISM = "SCRAM-SHA-512";
    private static final String DEFAULT_KAFKA_VERSION = "4.3.2";
    private static final Duration REAUTH_LIFETIME = Duration.ofSeconds(5);

    private static final String ALICE = "alice";
    private static final String ALICE_CLIENT_PASSWORD = "alice-client-password-123";
    private static final String ALICE_BROKER_USERNAME = "svc-alice";
    private static final String ALICE_BROKER_PASSWORD = "svc-alice-broker-password-123";
    private static final String BOB = "bob";
    private static final String BOB_CLIENT_PASSWORD = "bob-client-password-456";
    private static final String BOB_BROKER_USERNAME = "svc-bob";
    private static final String BOB_BROKER_PASSWORD = "svc-bob-broker-password-456";

    private static final String MTLS_SUBJECT = "system-test-mtls";
    private static final String MTLS_BROKER_USERNAME = "svc-mtls";
    private static final String MTLS_BROKER_PASSWORD = "svc-mtls-broker-password-123";

    private static final List<String> BROKER_ERROR_TEXT = List.of(
            "Authentication failed",
            "Invalid username or password",
            "Authentication failed during authentication",
            "SASL authentication failed",
            "Unsupported SASL mechanism");

    @TempDir(cleanup = CleanupMode.ON_SUCCESS)
    Path tempDirectory;

    private SaslKafkaContainer kafka;
    private KroxyliciousDistribution distribution;

    @BeforeAll
    void startKafkaAndPrepareDistribution() throws Exception {
        Assumptions.assumeTrue(DockerClientFactory.instance().isDockerAvailable(),
                "Docker is required for the packaged-proxy system tests");
        distribution = KroxyliciousDistribution.prepare();
        kafka = new SaslKafkaContainer(kafkaImage(),
                Map.of(
                        ALICE_BROKER_USERNAME, ALICE_BROKER_PASSWORD,
                        BOB_BROKER_USERNAME, BOB_BROKER_PASSWORD),
                REAUTH_LIFETIME);
        kafka.start();
        kafka.createScramUser(SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD);
        kafka.createScramUser(MTLS_BROKER_USERNAME, MTLS_BROKER_PASSWORD);
    }

    @AfterAll
    void stopKafka() {
        if (kafka != null) {
            kafka.stop();
        }
    }

    @Test
    void shouldProduceAndConsumeThroughTheProxyWithFixedPlainIdentity() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.PLAIN_USER, SaslKafkaContainer.PLAIN_PASSWORD, STORE_PASSWORD);
        String log = runProduceAndConsume(
                ProxyConfiguration.fixed(PLAIN_MECHANISM, SUBJECT, credentials),
                Map.of(),
                Map.of("plain-key", "plain-value"),
                "plain");
        assertThat(log)
                .contains("SASL initiation authenticated the upstream connection")
                .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.PLAIN_PASSWORD);
    }

    @Test
    void shouldProduceAndConsumeThroughTheProxyWithFixedScramSha256Identity() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD, STORE_PASSWORD);
        String log = runProduceAndConsume(
                ProxyConfiguration.fixed(SCRAM_MECHANISM, SUBJECT, credentials),
                Map.of(),
                Map.of("scram-key", "scram-value"),
                "scram");
        assertThat(log)
                .contains("SASL initiation authenticated the upstream connection")
                .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.SCRAM_PASSWORD);
    }

    @Test
    void shouldProduceAndConsumeMultipleRecordsThroughTheProxy() throws Exception {
        Map<String, String> records = new LinkedHashMap<>();
        for (int i = 0; i < 5; i++) {
            records.put("key-" + i, "value-" + i);
        }
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.PLAIN_USER, SaslKafkaContainer.PLAIN_PASSWORD, STORE_PASSWORD);
        runProduceAndConsume(
                ProxyConfiguration.fixed(PLAIN_MECHANISM, SUBJECT, credentials),
                Map.of(),
                records,
                "multiple");
    }

    @Test
    void shouldNotLeakSecretsIntoProxyLogs() throws Exception {
        TestCredentials plainCredentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.PLAIN_USER, SaslKafkaContainer.PLAIN_PASSWORD, STORE_PASSWORD);
        String plainLog = runProduceAndConsume(
                ProxyConfiguration.fixed(PLAIN_MECHANISM, SUBJECT, plainCredentials),
                Map.of(),
                Map.of("key", "value"),
                "proxy-logs-plain");

        TestCredentials scramCredentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD, STORE_PASSWORD);
        String scramLog = runProduceAndConsume(
                ProxyConfiguration.fixed(SCRAM_MECHANISM, SUBJECT, scramCredentials),
                Map.of(),
                Map.of("key", "value"),
                "proxy-logs-scram");

        assertThat(plainLog)
                .as("PLAIN proxy log")
                .contains("Loaded SASL initiation credentials")
                .contains("Kroxylicious is started")
                .doesNotContain(STORE_PASSWORD)
                .doesNotContain(SaslKafkaContainer.PLAIN_PASSWORD);
        assertThat(scramLog)
                .as("SCRAM proxy log")
                .contains("Loaded SASL initiation credentials")
                .contains("Kroxylicious is started")
                .doesNotContain(STORE_PASSWORD)
                .doesNotContain(SaslKafkaContainer.SCRAM_PASSWORD);
        assertThat(plainLog + scramLog)
                .as("all proxy logs")
                .doesNotContain(STORE_PASSWORD)
                .doesNotContain(SaslKafkaContainer.PLAIN_PASSWORD)
                .doesNotContain(SaslKafkaContainer.SCRAM_PASSWORD);
    }

    @Test
    void shouldMapEachTerminatedScramUserToItsOwnPlainUpstreamIdentity() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, STORE_PASSWORD,
                new TestCredentials.Credential(ALICE, ALICE_BROKER_USERNAME, ALICE_BROKER_PASSWORD),
                new TestCredentials.Credential(BOB, BOB_BROKER_USERNAME, BOB_BROKER_PASSWORD));
        TerminationCredentials termination = TerminationCredentials.create(tempDirectory, distribution,
                TERMINATION_STORE_PASSWORD, SCRAM_MECHANISM,
                new TerminationCredentials.User(ALICE, ALICE_CLIENT_PASSWORD),
                new TerminationCredentials.User(BOB, BOB_CLIENT_PASSWORD));
        ProxyConfiguration configuration = ProxyConfiguration.subject(PLAIN_MECHANISM, credentials)
                .withTermination(termination, SCRAM_MECHANISM);

        PackagedProxy proxy = startProxy(configuration);
        try {
            produceAndConsume(proxy, "subject-plain-alice",
                    scramClientConfiguration(ALICE, ALICE_CLIENT_PASSWORD),
                    Map.of("alice-key", "alice-value"));
            produceAndConsume(proxy, "subject-plain-bob",
                    scramClientConfiguration(BOB, BOB_CLIENT_PASSWORD),
                    Map.of("bob-key", "bob-value"));
        }
        catch (Exception e) {
            closeAfterFailure(proxy, e);
        }
        proxy.close();

        assertThat(proxy.log())
                .as("subject mode PLAIN proxy log")
                .contains("SASL initiation authenticated the upstream connection")
                .doesNotContain(STORE_PASSWORD, TERMINATION_STORE_PASSWORD)
                .doesNotContain(ALICE_CLIENT_PASSWORD, BOB_CLIENT_PASSWORD)
                .doesNotContain(ALICE_BROKER_PASSWORD, BOB_BROKER_PASSWORD);
    }

    @Test
    void shouldMapATerminatedScramUserToAScramUpstreamIdentity() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, STORE_PASSWORD,
                new TestCredentials.Credential(ALICE, SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD));
        TerminationCredentials termination = TerminationCredentials.create(tempDirectory, distribution,
                TERMINATION_STORE_PASSWORD, SCRAM_MECHANISM,
                new TerminationCredentials.User(ALICE, ALICE_CLIENT_PASSWORD));
        ProxyConfiguration configuration = ProxyConfiguration.subject(SCRAM_MECHANISM, credentials)
                .withTermination(termination, SCRAM_MECHANISM);

        String log = runProduceAndConsume(configuration,
                scramClientConfiguration(ALICE, ALICE_CLIENT_PASSWORD),
                Map.of("subject-scram-key", "subject-scram-value"),
                "subject-scram");
        assertThat(log)
                .as("subject mode SCRAM proxy log")
                .contains("SASL initiation authenticated the upstream connection")
                .doesNotContain(STORE_PASSWORD, TERMINATION_STORE_PASSWORD)
                .doesNotContain(ALICE_CLIENT_PASSWORD)
                .doesNotContain(SaslKafkaContainer.SCRAM_PASSWORD);
    }

    @Test
    void shouldAuthenticateAnMtlsClientAndInitiateScramUpstream() throws Exception {
        TestCertificates certificates = TestCertificates.create(tempDirectory, MTLS_SUBJECT, TLS_PASSWORD);
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, STORE_PASSWORD,
                new TestCredentials.Credential(MTLS_SUBJECT, MTLS_BROKER_USERNAME, MTLS_BROKER_PASSWORD));
        ProxyConfiguration configuration = ProxyConfiguration.subject(SCRAM_MECHANISM, credentials)
                .withMutualTlsGateway(certificates);

        String log = runProduceAndConsume(configuration,
                sslClientConfiguration(certificates),
                Map.of("mtls-key", "mtls-value"),
                "mtls");
        assertThat(log)
                .as("mTLS proxy log")
                .contains("SASL initiation authenticated the upstream connection")
                .doesNotContain(STORE_PASSWORD)
                .doesNotContain(MTLS_BROKER_PASSWORD)
                .doesNotContain(TLS_PASSWORD);
    }

    @Test
    void shouldReauthenticateTransparentlyWhileTheClientStaysActive() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD, STORE_PASSWORD);
        ProxyConfiguration configuration = ProxyConfiguration.fixed(SCRAM_MECHANISM, SUBJECT, credentials);

        String topic = topicName("reauth");
        PackagedProxy proxy = startProxy(configuration);
        try {
            KafkaClientSupport.createTopic(proxy.bootstrapServers(), topic);
            int produced = KafkaClientSupport.produceContinuously(proxy.bootstrapServers(), topic,
                    Duration.ofSeconds(12), Duration.ofMillis(250), Map.of());
            assertThat(produced)
                    .as("records produced across more than two reauthentication windows")
                    .isGreaterThan(20);
        }
        catch (Exception e) {
            closeAfterFailure(proxy, e);
        }
        proxy.close();

        assertThat(proxy.log())
                .as("reauthentication proxy log")
                .contains("Starting KIP-368 SASL reauthentication")
                .contains("KIP-368 SASL reauthentication succeeded")
                .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.SCRAM_PASSWORD);
    }

    @Test
    void shouldFailGenericallyAndCloseForAWrongUpstreamCredential() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.PLAIN_USER, "wrong-broker-password", STORE_PASSWORD);
        String log = assertGenericFailureAndClose(
                ProxyConfiguration.fixed(PLAIN_MECHANISM, SUBJECT, credentials),
                STORE_PASSWORD, "wrong-broker-password", SaslKafkaContainer.PLAIN_PASSWORD);

        assertThat(log)
                .as("wrong-credential proxy log")
                .contains("SASL initiation failed")
                .doesNotContain(STORE_PASSWORD, "wrong-broker-password", SaslKafkaContainer.PLAIN_PASSWORD);
        assertNoBrokerErrorText(log);
    }

    @Test
    void shouldFailGenericallyAndCloseWhenTheBrokerDoesNotSupportTheConfiguredMechanism() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.SCRAM_USER, SaslKafkaContainer.SCRAM_PASSWORD, STORE_PASSWORD);
        String log = assertGenericFailureAndClose(
                ProxyConfiguration.fixed(SCRAM_512_MECHANISM, SUBJECT, credentials),
                STORE_PASSWORD, SaslKafkaContainer.SCRAM_PASSWORD);

        assertThat(log)
                .as("unsupported-mechanism proxy log")
                .contains("The broker rejected the SASL handshake")
                .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.SCRAM_PASSWORD);
        assertNoBrokerErrorText(log);
    }

    @Test
    void shouldRejectClientSaslPassthroughAndClose() throws Exception {
        TestCredentials credentials = TestCredentials.create(tempDirectory, distribution, SUBJECT,
                SaslKafkaContainer.PLAIN_USER, SaslKafkaContainer.PLAIN_PASSWORD, STORE_PASSWORD);
        ProxyConfiguration configuration = ProxyConfiguration.fixed(PLAIN_MECHANISM, SUBJECT, credentials);

        PackagedProxy proxy = startProxy(configuration);
        try (KafkaClient client = new KafkaClient("localhost", proxy.port())) {
            Response response = client.getSync(
                    new Request(ApiKeys.SASL_HANDSHAKE,
                            ApiKeys.SASL_HANDSHAKE.latestVersion(),
                            "system-test-client-sasl",
                            new SaslHandshakeRequestData().setMechanism(SCRAM_MECHANISM)));
            assertThat(response.toString())
                    .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.PLAIN_PASSWORD);
            assertNoBrokerErrorText(response.toString());

            SaslHandshakeResponseData handshake = (SaslHandshakeResponseData) response.payload().message();
            assertThat(Errors.forCode(handshake.errorCode())).isEqualTo(Errors.UNSUPPORTED_SASL_MECHANISM);
            assertThat(handshake.mechanisms()).isEmpty();
            await().atMost(Duration.ofSeconds(10))
                    .untilAsserted(() -> assertThat(client.isOpen()).isFalse());
        }
        catch (Exception e) {
            closeAfterFailure(proxy, e);
        }
        proxy.close();

        assertThat(proxy.log())
                .as("client SASL passthrough proxy log")
                .contains("Rejecting client-originated SASL frame")
                .doesNotContain(STORE_PASSWORD, SaslKafkaContainer.PLAIN_PASSWORD);
    }

    private String runProduceAndConsume(ProxyConfiguration configuration,
                                        Map<String, Object> clientConfiguration,
                                        Map<String, String> records,
                                        String topicPrefix)
            throws Exception {
        PackagedProxy proxy = startProxy(configuration);
        try {
            produceAndConsume(proxy, topicPrefix, clientConfiguration, records);
        }
        catch (Exception e) {
            closeAfterFailure(proxy, e);
        }
        proxy.close();
        return proxy.log();
    }

    private static void produceAndConsume(PackagedProxy proxy,
                                          String topicPrefix,
                                          Map<String, Object> clientConfiguration,
                                          Map<String, String> records)
            throws Exception {
        String topic = topicName(topicPrefix);
        KafkaClientSupport.createTopic(proxy.bootstrapServers(), topic, clientConfiguration);
        KafkaClientSupport.produceAndConsume(proxy.bootstrapServers(), topic, records, clientConfiguration);
    }

    private String assertGenericFailureAndClose(ProxyConfiguration configuration, String... secrets) throws Exception {
        PackagedProxy proxy = startProxy(configuration);
        try (KafkaClient client = new KafkaClient("localhost", proxy.port())) {
            Response response = client.getSync(
                    new Request(ApiKeys.DESCRIBE_CLUSTER,
                            ApiKeys.DESCRIBE_CLUSTER.latestVersion(),
                            "system-test-generic-failure",
                            new DescribeClusterRequestData()));
            assertThat(response.toString())
                    .as("client-visible failure response")
                    .doesNotContain(secrets);
            assertNoBrokerErrorText(response.toString());

            DescribeClusterResponseData describeCluster = (DescribeClusterResponseData) response.payload().message();
            assertThat(Errors.forCode(describeCluster.errorCode())).isEqualTo(Errors.UNKNOWN_SERVER_ERROR);
            assertThat(describeCluster.errorMessage()).isNullOrEmpty();
            await().atMost(Duration.ofSeconds(10))
                    .untilAsserted(() -> assertThat(client.isOpen()).isFalse());
        }
        catch (Exception e) {
            closeAfterFailure(proxy, e);
        }
        proxy.close();
        return proxy.log();
    }

    private PackagedProxy startProxy(ProxyConfiguration configuration) throws Exception {
        return PackagedProxy.start(distribution, tempDirectory, configuration, kafka.bootstrapServers());
    }

    private static Map<String, Object> scramClientConfiguration(String username, String password) {
        String jaasConfig = String.format(
                "org.apache.kafka.common.security.scram.ScramLoginModule required username=\"%s\" password=\"%s\";",
                username, password);
        return Map.of(
                CommonClientConfigs.CLIENT_ID_CONFIG, "system-test-scram-client",
                CommonClientConfigs.SECURITY_PROTOCOL_CONFIG, "SASL_PLAINTEXT",
                SaslConfigs.SASL_MECHANISM, SCRAM_MECHANISM,
                SaslConfigs.SASL_JAAS_CONFIG, jaasConfig);
    }

    private static Map<String, Object> sslClientConfiguration(TestCertificates certificates) {
        return Map.of(
                CommonClientConfigs.CLIENT_ID_CONFIG, "system-test-mtls-client",
                CommonClientConfigs.SECURITY_PROTOCOL_CONFIG, "SSL",
                SslConfigs.SSL_KEYSTORE_LOCATION_CONFIG, certificates.clientKeyStore().toString(),
                SslConfigs.SSL_KEYSTORE_TYPE_CONFIG, "PKCS12",
                SslConfigs.SSL_KEYSTORE_PASSWORD_CONFIG, certificates.password(),
                SslConfigs.SSL_KEY_PASSWORD_CONFIG, certificates.password(),
                SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, certificates.clientTrustStore().toString(),
                SslConfigs.SSL_TRUSTSTORE_TYPE_CONFIG, "PKCS12",
                SslConfigs.SSL_TRUSTSTORE_PASSWORD_CONFIG, certificates.password());
    }

    private static void assertNoBrokerErrorText(String value) {
        assertThat(value)
                .as("client response or proxy log must not contain broker error text")
                .doesNotContain(BROKER_ERROR_TEXT.toArray(String[]::new));
    }

    private static void closeAfterFailure(PackagedProxy proxy, Exception failure) {
        proxy.close();
        throw new IllegalStateException("The system test failed; proxy output follows:"
                + System.lineSeparator() + proxy.log(), failure);
    }

    private static String topicName(String prefix) {
        return "system-it-" + prefix + "-" + UUID.randomUUID();
    }

    private static DockerImageName kafkaImage() {
        String image = System.getProperty("kafka.container.image");
        if (image != null && !image.isBlank()) {
            return DockerImageName.parse(image);
        }
        String version = System.getProperty("kafka.container.version", DEFAULT_KAFKA_VERSION);
        return DockerImageName.parse("apache/kafka:" + version);
    }

    static boolean isDockerAvailable() {
        return DockerClientFactory.instance().isDockerAvailable();
    }
}
