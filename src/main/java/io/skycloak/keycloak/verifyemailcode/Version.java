package io.skycloak.keycloak.verifyemailcode;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

final class Version {
    static final String NAME = "keycloak-verify-email-code";
    static final String RESOURCE_PATH = "/io/skycloak/keycloak/verifyemailcode/version.properties";
    static final String VERSION = loadVersion(RESOURCE_PATH);

    private Version() {}

    static String loadVersion(String resourcePath) {
        try (InputStream in = Version.class.getResourceAsStream(resourcePath)) {
            return readVersion(in, resourcePath);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read version resource: " + resourcePath, e);
        }
    }

    static String readVersion(InputStream in, String source) throws IOException {
        if (in == null) {
            throw new IllegalStateException("Missing version resource: " + source);
        }
        Properties properties = new Properties();
        properties.load(in);
        String version = properties.getProperty("version");
        if (version == null || version.isBlank()) {
            throw new IllegalStateException("Empty version in resource: " + source);
        }
        version = version.trim();
        if (version.contains("${")) {
            throw new IllegalStateException("Unfiltered version placeholder in resource: " + source);
        }
        return version;
    }
}
