package io.skycloak.keycloak.verifyemailcode;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

final class VersionTest {
    @Test
    void providerVersionMatchesPom() {
        assertEquals(System.getProperty("project.version"), Version.VERSION);
    }

    @Test
    void failsWhenResourceIsMissing() {
        assertThrows(IllegalStateException.class,
                () -> Version.loadVersion("/io/skycloak/keycloak/verifyemailcode/missing.properties"));
    }

    @Test
    void failsWhenVersionIsEmpty() {
        assertThrows(IllegalStateException.class,
                () -> Version.readVersion(stream(""), "empty.properties"));
        assertThrows(IllegalStateException.class,
                () -> Version.readVersion(stream("version=   \n"), "blank.properties"));
        assertThrows(IllegalStateException.class,
                () -> Version.readVersion(stream("other=1.0.0\n"), "missing-key.properties"));
    }

    @Test
    void failsWhenVersionIsUnfilledPlaceholder() {
        assertThrows(IllegalStateException.class,
                () -> Version.readVersion(stream("version=${project.version}\n"), "unfiltered.properties"));
    }

    @Test
    void readsTrimmedVersion() throws IOException {
        assertEquals("1.2.3",
                Version.readVersion(stream("version= 1.2.3 \n"), "valid.properties"));
    }

    private static ByteArrayInputStream stream(String content) {
        return new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));
    }
}
