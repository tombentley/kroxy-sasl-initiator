/*
 * Copyright Kroxylicious Authors.
 *
 * Licensed under the Apache Software License version 2.0, available at http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.tombentley.kroxylicious.filter.sasl.initiation.system;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Generates the self-signed certificates used by the mTLS system test.
 * <p>
 * The test uses {@code keytool} directly rather than linking a certificate-generation library so that the system-test
 * module remains a black-box deployment test.
 * </p>
 */
final class TestCertificates {

    private static final String SERVER_ALIAS = "proxy-server";
    private static final String CLIENT_ALIAS = "proxy-client";

    private final Path serverKeyStore;
    private final Path serverKeyStorePasswordFile;
    private final Path serverTrustStore;
    private final Path serverTrustStorePasswordFile;
    private final Path clientKeyStore;
    private final Path clientTrustStore;
    private final String password;

    private TestCertificates(Path serverKeyStore,
                             Path serverKeyStorePasswordFile,
                             Path serverTrustStore,
                             Path serverTrustStorePasswordFile,
                             Path clientKeyStore,
                             Path clientTrustStore,
                             String password) {
        this.serverKeyStore = serverKeyStore;
        this.serverKeyStorePasswordFile = serverKeyStorePasswordFile;
        this.serverTrustStore = serverTrustStore;
        this.serverTrustStorePasswordFile = serverTrustStorePasswordFile;
        this.clientKeyStore = clientKeyStore;
        this.clientTrustStore = clientTrustStore;
        this.password = password;
    }

    /**
     * Generates a server certificate for {@code localhost} and a client certificate whose SAN DNS name is the client
     * subject.
     *
     * @param directory the test working directory
     * @param clientSubject the client certificate SAN DNS name and proxy subject
     * @param password the password used for every generated store and key
     * @return the generated material
     * @throws IOException if a file cannot be written
     * @throws InterruptedException if {@code keytool} is interrupted
     */
    static TestCertificates create(Path directory, String clientSubject, String password)
            throws IOException, InterruptedException {
        Files.createDirectories(directory);
        Path certificatesDirectory = Files.createTempDirectory(directory, "certificates-");
        Path serverKeyStore = certificatesDirectory.resolve("proxy-server.p12");
        Path serverKeyStorePasswordFile = certificatesDirectory.resolve("proxy-server.password");
        Path serverCertificate = certificatesDirectory.resolve("proxy-server.crt");
        Path serverTrustStore = certificatesDirectory.resolve("proxy-trust.p12");
        Path serverTrustStorePasswordFile = certificatesDirectory.resolve("proxy-trust.password");
        Path clientKeyStore = certificatesDirectory.resolve("client.p12");
        Path clientCertificate = certificatesDirectory.resolve("client.crt");
        Path clientTrustStore = certificatesDirectory.resolve("client-trust.p12");

        writePassword(serverKeyStorePasswordFile, password);
        writePassword(serverTrustStorePasswordFile, password);

        runKeytool(certificatesDirectory,
                "-genkeypair",
                "-alias", SERVER_ALIAS,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "3650",
                "-dname", "CN=localhost,OU=System Tests,O=Kroxylicious,L=London,ST=London,C=GB",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-keystore", serverKeyStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password,
                "-keypass", password);
        runKeytool(certificatesDirectory,
                "-exportcert",
                "-alias", SERVER_ALIAS,
                "-keystore", serverKeyStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password,
                "-rfc",
                "-file", serverCertificate.toString());

        runKeytool(certificatesDirectory,
                "-genkeypair",
                "-alias", CLIENT_ALIAS,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "3650",
                "-dname", "CN=" + clientSubject + ",OU=System Tests,O=Kroxylicious,L=London,ST=London,C=GB",
                "-ext", "SAN=dns:" + clientSubject,
                "-keystore", clientKeyStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password,
                "-keypass", password);
        runKeytool(certificatesDirectory,
                "-exportcert",
                "-alias", CLIENT_ALIAS,
                "-keystore", clientKeyStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password,
                "-rfc",
                "-file", clientCertificate.toString());

        runKeytool(certificatesDirectory,
                "-importcert",
                "-noprompt",
                "-alias", SERVER_ALIAS,
                "-file", serverCertificate.toString(),
                "-keystore", clientTrustStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password);
        runKeytool(certificatesDirectory,
                "-importcert",
                "-noprompt",
                "-alias", CLIENT_ALIAS,
                "-file", clientCertificate.toString(),
                "-keystore", serverTrustStore.toString(),
                "-storetype", "PKCS12",
                "-storepass", password);

        TestCredentials.setOwnerOnly(serverKeyStore);
        TestCredentials.setOwnerOnly(clientKeyStore);
        TestCredentials.setOwnerOnly(clientTrustStore);
        TestCredentials.setOwnerOnly(serverTrustStore);
        return new TestCertificates(serverKeyStore, serverKeyStorePasswordFile,
                serverTrustStore, serverTrustStorePasswordFile,
                clientKeyStore, clientTrustStore, password);
    }

    /**
     * Returns the proxy server key store.
     *
     * @return the key store
     */
    Path serverKeyStore() {
        return serverKeyStore;
    }

    /**
     * Returns the password file for the proxy server key store.
     *
     * @return the password file
     */
    Path serverKeyStorePasswordFile() {
        return serverKeyStorePasswordFile;
    }

    /**
     * Returns the proxy trust store containing the client certificate.
     *
     * @return the trust store
     */
    Path serverTrustStore() {
        return serverTrustStore;
    }

    /**
     * Returns the password file for the proxy trust store.
     *
     * @return the password file
     */
    Path serverTrustStorePasswordFile() {
        return serverTrustStorePasswordFile;
    }

    /**
     * Returns the client key store.
     *
     * @return the key store
     */
    Path clientKeyStore() {
        return clientKeyStore;
    }

    /**
     * Returns the client trust store containing the server certificate.
     *
     * @return the trust store
     */
    Path clientTrustStore() {
        return clientTrustStore;
    }

    /**
     * Returns the password used for the client stores and key.
     *
     * @return the password
     */
    String password() {
        return password;
    }

    private static void runKeytool(Path directory, String... arguments) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", keytoolExecutable()).toString());
        command.addAll(List.of(arguments));

        Path log = directory.resolve("keytool.log");
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
        Process process = builder.start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException("keytool did not finish within 60 seconds");
        }
        if (process.exitValue() != 0) {
            String output = Files.isRegularFile(log) ? Files.readString(log, StandardCharsets.UTF_8) : "";
            throw new IllegalStateException("keytool failed with exit code " + process.exitValue()
                    + System.lineSeparator() + output);
        }
    }

    private static String keytoolExecutable() {
        return System.getProperty("os.name", "").toLowerCase().contains("win") ? "keytool.exe" : "keytool";
    }

    private static void writePassword(Path file, String password) throws IOException {
        Files.writeString(file, password + System.lineSeparator(), StandardCharsets.UTF_8);
        TestCredentials.setOwnerOnly(file);
    }
}
