package io.skycloak.keycloak.verifyemailcode;

import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class VerificationCodeGeneratorTest {

    @Test
    void generatesOnlyDigitsForEveryAllowedLength() {
        for (int length = VerifyEmailCodeSettings.MIN_CODE_LENGTH;
                length <= VerifyEmailCodeSettings.MAX_CODE_LENGTH;
                length++) {
            String code = VerificationCodeGenerator.generateCode(length);
            assertEquals(length, code.length());
            assertTrue(code.matches("\\d{" + length + "}"), "Expected digits only: " + code);
        }
    }

    @Test
    void usesSuppliedSecureRandomAndPreservesLeadingZeros() {
        AtomicInteger calls = new AtomicInteger();
        int[] sequence = {0, 0, 4, 2, 1, 9};
        SecureRandom random = new SecureRandom() {
            @Override
            public int nextInt(int bound) {
                assertEquals(10, bound);
                return sequence[calls.getAndIncrement()];
            }
        };

        String code = VerificationCodeGenerator.generateCode(6, random);
        assertEquals("004219", code);
        assertEquals(6, calls.get());
    }

    @Test
    void rejectsLengthOutsideFourThroughTen() {
        assertThrows(IllegalArgumentException.class, () -> VerificationCodeGenerator.generateCode(3));
        assertThrows(IllegalArgumentException.class, () -> VerificationCodeGenerator.generateCode(11));
        assertThrows(IllegalArgumentException.class, () -> VerificationCodeGenerator.generateCode(0));
    }

    @Test
    void generatesDistinctHexSalts() {
        String first = VerificationCodeGenerator.generateSalt();
        String second = VerificationCodeGenerator.generateSalt();
        assertEquals(VerificationCodeGenerator.SALT_BYTES * 2, first.length());
        assertTrue(first.matches("[0-9a-f]{32}"));
        assertNotEquals(first, second);
    }
}
