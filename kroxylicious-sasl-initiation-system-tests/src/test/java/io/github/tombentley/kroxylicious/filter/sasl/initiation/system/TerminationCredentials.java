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
 * Creates a SCRAM credential store for the {@code SaslTermination} filter with the distribution's
 * {@code scram-credential-tool}.
 */
final class TerminationCredentials {

    private final Path storeFile;
    private final Path storePasswordFile;

    private TerminationCredentials(Path storeFile, Path storePasswordFile) {
        this.storeFile = storeFile;
        this.storePasswordFile = storePasswordFile;
    }

    /**
     * A client SCRAM user.
     *
     * @param username the client username
     * @param password the client password
     */
    record User(String username, String password) {}

    /**
     * Creates a SCRAM credential store containing the supplied users.
     *
     * @param directory the test working directory
     * @param distribution the prepared Kroxylicious distribution
     * @param storePassword the SCRAM credential file password
     * @param mechanism the SCRAM mechanism
     * @param users the client users
     * @return the store paths
     * @throws IOException if a file cannot be written
     * @throws InterruptedException if the tool process is interrupted
     */
    static TerminationCredentials create(Path directory,
                                         KroxyliciousDistribution distribution,
                                         String storePassword,
                                         String mechanism,
                                         User... users)
            throws IOException, InterruptedException {
        Files.createDirectories(directory);
        Path credentialsDirectory = Files.createTempDirectory(directory, "termination-credentials-");
        Path storeFile = credentialsDirectory.resolve("termination-credentials.p12");
        Path storePasswordFile = credentialsDirectory.resolve("termination-credentials.password");

        Files.writeString(storePasswordFile, storePassword + System.lineSeparator(), StandardCharsets.UTF_8);
        TestCredentials.setOwnerOnly(storePasswordFile);

        runTool(credentialsDirectory, distribution,
                "--unlock-insecure-options", "create",
                "--file", storeFile.toString(),
                "--password", storePassword);
        for (User user : users) {
            runTool(credentialsDirectory, distribution,
                    "--unlock-insecure-options", "add-user",
                    "--file", storeFile.toString(),
                    "--username", user.username(),
                    "--mechanism", mechanism,
                    "--password", storePassword,
                    "--user-password", user.password());
        }
        TestCredentials.setOwnerOnly(storeFile);
        return new TerminationCredentials(storeFile, storePasswordFile);
    }

    /**
     * Returns the SCRAM credential store.
     *
     * @return the store file
     */
    Path storeFile() {
        return storeFile;
    }

    /**
     * Returns the file containing the store password.
     *
     * @return the password file
     */
    Path storePasswordFile() {
        return storePasswordFile;
    }

    private static void runTool(Path directory,
                                KroxyliciousDistribution distribution,
                                String... arguments)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(distribution.home().resolve("bin/scram-credential-tool.sh").toString());
        command.addAll(List.of(arguments));

        Path log = directory.resolve("scram-credential-tool.log");
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
        Process process = builder.start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException("The SCRAM credential tool did not finish within 60 seconds");
        }
        if (process.exitValue() != 0) {
            String output = Files.isRegularFile(log) ? Files.readString(log, StandardCharsets.UTF_8) : "";
            throw new IllegalStateException("The SCRAM credential tool failed with exit code " + process.exitValue()
                    + System.lineSeparator() + output);
        }
    }
}
