package io.skycloak.keycloak.verifyemailcode;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class VerificationCodeHasherTest {

    @Test
    void hashesWithSaltAndDoesNotContainPlainCode() {
        String saltA = "00112233445566778899aabbccddeeff";
        String saltB = "ffeeddccbbaa99887766554433221100";
        String code = "123456";

        String hashA1 = VerificationCodeHasher.hash(code, saltA);
        String hashA2 = VerificationCodeHasher.hash(code, saltA);
        String hashB = VerificationCodeHasher.hash(code, saltB);

        assertEquals(64, hashA1.length());
        assertTrue(hashA1.matches("[0-9a-f]{64}"));
        assertEquals(hashA1, hashA2);
        assertNotEquals(hashA1, hashB);
        assertFalse(hashA1.contains(code));
    }

    @Test
    void matchesExpectedHashAndRejectsMismatchesOrInvalidInputs() {
        String salt = VerificationCodeGenerator.generateSalt();
        String code = "482910";
        String hash = VerificationCodeHasher.hash(code, salt);

        assertTrue(VerificationCodeHasher.matches(code, salt, hash));
        assertFalse(VerificationCodeHasher.matches("482911", salt, hash));
        assertFalse(VerificationCodeHasher.matches(code, VerificationCodeGenerator.generateSalt(), hash));
        assertFalse(VerificationCodeHasher.matches(null, salt, hash));
        assertFalse(VerificationCodeHasher.matches("", salt, hash));
        assertFalse(VerificationCodeHasher.matches(code, null, hash));
        assertFalse(VerificationCodeHasher.matches(code, "not-hex", hash));
        assertFalse(VerificationCodeHasher.matches(code, salt, null));
        assertFalse(VerificationCodeHasher.matches(code, salt, "not-hex"));
    }
}
