package io.skycloak.keycloak.verifyemailcode;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class VerifyEmailCodeSettingsTest {

    @Test
    void defaultsMatchDocumentedValues() {
        VerifyEmailCodeSettings s = VerifyEmailCodeSettings.defaults();
        assertEquals(6, s.codeLength());
        assertEquals(600, s.codeTtlSeconds());
        assertEquals(Duration.ofMinutes(10), s.codeTtl());
        assertEquals(5, s.maxAttempts());
        assertEquals(60, s.resendCooldownSeconds());
        assertEquals(Duration.ofSeconds(60), s.resendCooldown());
        assertEquals(5, s.maxSendsPerHour());
        assertEquals(3600L, VerifyEmailCodeSettings.SEND_WINDOW_SECONDS);
    }

    @Test
    void nullBlankAndUnparseableValuesFallBackToDefaults() {
        Map<String, String> config = new HashMap<>();
        config.put(VerifyEmailCodeSettings.CODE_LENGTH, "abc");
        config.put(VerifyEmailCodeSettings.CODE_TTL_SECONDS, "  ");
        config.put(VerifyEmailCodeSettings.MAX_ATTEMPTS, null);
        config.put(VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "ten");
        config.put(VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "");

        VerifyEmailCodeSettings fromNull = VerifyEmailCodeSettings.fromConfig(null);
        VerifyEmailCodeSettings fromBad = VerifyEmailCodeSettings.fromConfig(config);
        VerifyEmailCodeSettings defaults = VerifyEmailCodeSettings.defaults();

        assertEquals(defaults, fromNull);
        assertEquals(defaults, fromBad);
    }

    @Test
    void parsesValidConfiguredValues() {
        VerifyEmailCodeSettings s = VerifyEmailCodeSettings.fromConfig(Map.of(
                VerifyEmailCodeSettings.CODE_LENGTH, " 8 ",
                VerifyEmailCodeSettings.CODE_TTL_SECONDS, "300",
                VerifyEmailCodeSettings.MAX_ATTEMPTS, "3",
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "90",
                VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "10"));

        assertEquals(8, s.codeLength());
        assertEquals(300, s.codeTtlSeconds());
        assertEquals(3, s.maxAttempts());
        assertEquals(90, s.resendCooldownSeconds());
        assertEquals(10, s.maxSendsPerHour());
    }

    @Test
    void clampsCodeLengthToFourThroughTen() {
        assertEquals(4, VerifyEmailCodeSettings.fromConfig(Map.of(VerifyEmailCodeSettings.CODE_LENGTH, "3")).codeLength());
        assertEquals(4, VerifyEmailCodeSettings.fromConfig(Map.of(VerifyEmailCodeSettings.CODE_LENGTH, "4")).codeLength());
        assertEquals(10, VerifyEmailCodeSettings.fromConfig(Map.of(VerifyEmailCodeSettings.CODE_LENGTH, "10")).codeLength());
        assertEquals(10, VerifyEmailCodeSettings.fromConfig(Map.of(VerifyEmailCodeSettings.CODE_LENGTH, "12")).codeLength());

        VerifyEmailCodeSettings direct = new VerifyEmailCodeSettings(2, 0, 0, -5, -1);
        assertEquals(4, direct.codeLength());
        assertEquals(1, direct.codeTtlSeconds());
        assertEquals(1, direct.maxAttempts());
        assertEquals(60, direct.resendCooldownSeconds());
        assertEquals(5, direct.maxSendsPerHour());
    }

    @Test
    void negativeMaxSendsPerHourFallsBackToDefault() {
        VerifyEmailCodeSettings s = VerifyEmailCodeSettings.fromConfig(Map.of(
                VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "-1"));
        assertEquals(5, s.maxSendsPerHour());
    }

    @Test
    void negativeResendCooldownFallsBackToDefault() {
        VerifyEmailCodeSettings s = VerifyEmailCodeSettings.fromConfig(Map.of(
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "-1"));
        assertEquals(60, s.resendCooldownSeconds());
    }

    @Test
    void nonPositiveTtlAndAttemptsFallBackWhileZeroDisablesCooldownAndSendCap() {
        VerifyEmailCodeSettings s = VerifyEmailCodeSettings.fromConfig(Map.of(
                VerifyEmailCodeSettings.CODE_TTL_SECONDS, "0",
                VerifyEmailCodeSettings.MAX_ATTEMPTS, "-3",
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "0",
                VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "0"));

        assertEquals(600, s.codeTtlSeconds());
        assertEquals(5, s.maxAttempts());
        assertEquals(0, s.resendCooldownSeconds());
        assertEquals(0, s.maxSendsPerHour());
    }
}
