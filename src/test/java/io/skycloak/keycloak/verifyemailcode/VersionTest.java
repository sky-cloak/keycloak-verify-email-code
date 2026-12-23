package io.skycloak.keycloak.verifyemailcode;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class VersionTest {
    @Test
    void providerVersionMatchesPom() {
        assertEquals(System.getProperty("project.version"), Version.VERSION);
    }
}
