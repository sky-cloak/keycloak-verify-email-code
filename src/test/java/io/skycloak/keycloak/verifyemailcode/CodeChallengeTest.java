package io.skycloak.keycloak.verifyemailcode;

import java.security.MessageDigest;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

final class CodeChallengeTest {

    private static final long ISSUED_AT = 1_700_000_000L;

    @Test
    void verificationUsesConstantTimeDigestComparison() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        CodeChallenge challenge = CodeChallenge.issue("654321", ISSUED_AT, settings);
        HexFormat hex = HexFormat.of();
        byte[] expected = hex.parseHex(challenge.hash());
        byte[] wrong = hex.parseHex(VerificationCodeHasher.hash("154321", challenge.salt()));

        // Reverse both results so a shortcut around the comparison fails the test.
        try (MockedStatic<MessageDigest> digest = mockStatic(MessageDigest.class, CALLS_REAL_METHODS)) {
            digest.when(() -> MessageDigest.isEqual(wrong, expected)).thenReturn(true);
            digest.when(() -> MessageDigest.isEqual(expected, wrong)).thenReturn(true);
            digest.when(() -> MessageDigest.isEqual(expected, expected)).thenReturn(false);

            assertTrue(challenge.verify("154321", ISSUED_AT, settings).valid());
            assertFalse(challenge.verify("654321", ISSUED_AT, settings).valid());
        }
    }

    @Test
    void validCodeSucceedsOnceAndIsThenSingleUse() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        String plainCode = "654321";
        CodeChallenge challenge = CodeChallenge.issue(plainCode, ISSUED_AT, settings);

        assertFalse(challenge.toString().contains(plainCode));
        assertFalse(challenge.toString().contains(challenge.hash()));
        assertFalse(challenge.toString().contains(challenge.salt()));

        VerifyOutcome first = challenge.verify(" 654321 ", ISSUED_AT + 10, settings);
        assertTrue(first.valid());
        assertEquals(VerifyResult.VALID, first.result());
        assertTrue(first.challenge().consumed());
        assertTrue(first.challenge().isVoid(settings.maxAttempts()));

        VerifyOutcome second = first.challenge().verify(plainCode, ISSUED_AT + 11, settings);
        assertFalse(second.valid());
        assertEquals(VerifyResult.ALREADY_USED, second.result());
    }

    @Test
    void expiredCodeIsRefusedAtAndAfterExpiry() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        String plainCode = "112233";
        CodeChallenge challenge = CodeChallenge.issue(plainCode, ISSUED_AT, settings);

        assertFalse(challenge.isExpired(ISSUED_AT + 599));
        assertTrue(challenge.isExpired(ISSUED_AT + 600));

        VerifyOutcome atExpiry = challenge.verify(plainCode, ISSUED_AT + 600, settings);
        assertFalse(atExpiry.valid());
        assertEquals(VerifyResult.EXPIRED, atExpiry.result());
        assertFalse(atExpiry.challenge().consumed());

        VerifyOutcome beforeExpiry = challenge.verify(plainCode, ISSUED_AT + 599, settings);
        assertTrue(beforeExpiry.valid());
        assertEquals(VerifyResult.VALID, beforeExpiry.result());
    }

    @Test
    void codeIsVoidAfterMaxWrongTriesAndRefusesRightCodeAfterward() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        String plainCode = "778899";
        CodeChallenge current = CodeChallenge.issue(plainCode, ISSUED_AT, settings);

        for (int i = 1; i < settings.maxAttempts(); i++) {
            VerifyOutcome wrong = current.verify("000000", ISSUED_AT + i, settings);
            assertFalse(wrong.valid());
            assertEquals(VerifyResult.INVALID_CODE, wrong.result());
            assertEquals(i, wrong.challenge().failedAttempts());
            assertFalse(wrong.challenge().isExhausted(settings.maxAttempts()));
            current = wrong.challenge();
        }

        VerifyOutcome finalWrong = current.verify("000000", ISSUED_AT + 10, settings);
        assertFalse(finalWrong.valid());
        assertEquals(VerifyResult.MAX_ATTEMPTS, finalWrong.result());
        assertEquals(settings.maxAttempts(), finalWrong.challenge().failedAttempts());
        assertTrue(finalWrong.challenge().isExhausted(settings.maxAttempts()));
        assertTrue(finalWrong.challenge().isVoid(settings.maxAttempts()));

        VerifyOutcome rightAfterVoid = finalWrong.challenge().verify(plainCode, ISSUED_AT + 11, settings);
        assertFalse(rightAfterVoid.valid());
        assertEquals(VerifyResult.MAX_ATTEMPTS, rightAfterVoid.result());
        assertFalse(rightAfterVoid.challenge().consumed());
    }

    @Test
    void resendCooldownTracksRemainingSeconds() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        CodeChallenge challenge = CodeChallenge.issue("135790", ISSUED_AT, settings);

        assertFalse(challenge.canResend(ISSUED_AT, settings.resendCooldownSeconds()));
        assertEquals(60L, challenge.resendAvailableInSeconds(ISSUED_AT, settings.resendCooldownSeconds()));

        assertFalse(challenge.canResend(ISSUED_AT + 59, settings.resendCooldownSeconds()));
        assertEquals(1L, challenge.resendAvailableInSeconds(ISSUED_AT + 59, settings.resendCooldownSeconds()));

        assertTrue(challenge.canResend(ISSUED_AT + 60, settings.resendCooldownSeconds()));
        assertEquals(0L, challenge.resendAvailableInSeconds(ISSUED_AT + 60, settings.resendCooldownSeconds()));

        assertTrue(challenge.canResend(ISSUED_AT, 0));
        assertEquals(0L, challenge.resendAvailableInSeconds(ISSUED_AT, 0));
    }
}
