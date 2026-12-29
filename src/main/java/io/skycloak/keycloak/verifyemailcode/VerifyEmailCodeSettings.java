package io.skycloak.keycloak.verifyemailcode;

import java.time.Duration;
import java.util.Map;

/**
 * Per-realm settings for email verification by code.
 * Every missing, blank or unparseable value falls back to its documented default,
 * and numeric values are clamped to the supported range.
 * A value of 0 turns off the resend cooldown or the hourly send cap. A negative value for
 * either of them falls back to its default (60 seconds, 5 sends).
 */
public record VerifyEmailCodeSettings(
        int codeLength,
        int codeTtlSeconds,
        int maxAttempts,
        int resendCooldownSeconds,
        int maxSendsPerHour) {

    public static final String CODE_LENGTH = "code-length";
    public static final String CODE_TTL_SECONDS = "code-ttl-seconds";
    public static final String MAX_ATTEMPTS = "max-attempts";
    public static final String RESEND_COOLDOWN_SECONDS = "resend-cooldown-seconds";
    public static final String MAX_SENDS_PER_HOUR = "max-sends-per-hour";

    public static final int DEFAULT_CODE_LENGTH = 6;
    public static final int MIN_CODE_LENGTH = 4;
    public static final int MAX_CODE_LENGTH = 10;
    public static final int DEFAULT_CODE_TTL_SECONDS = 600;
    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final int DEFAULT_RESEND_COOLDOWN_SECONDS = 60;
    public static final int DEFAULT_MAX_SENDS_PER_HOUR = 5;

    /** Fixed window for the server-wide per-user send cap. */
    public static final long SEND_WINDOW_SECONDS = 3600L;

    public VerifyEmailCodeSettings {
        codeLength = clamp(codeLength, MIN_CODE_LENGTH, MAX_CODE_LENGTH);
        codeTtlSeconds = Math.max(1, codeTtlSeconds);
        maxAttempts = Math.max(1, maxAttempts);
        resendCooldownSeconds = resendCooldownSeconds < 0 ? DEFAULT_RESEND_COOLDOWN_SECONDS : resendCooldownSeconds;
        maxSendsPerHour = maxSendsPerHour < 0 ? DEFAULT_MAX_SENDS_PER_HOUR : maxSendsPerHour;
    }

    public static VerifyEmailCodeSettings defaults() {
        return fromConfig(Map.of());
    }

    public static VerifyEmailCodeSettings fromConfig(Map<String, String> config) {
        Map<String, String> c = config == null ? Map.of() : config;
        int codeLength = clamp(parseInt(c.get(CODE_LENGTH), DEFAULT_CODE_LENGTH), MIN_CODE_LENGTH, MAX_CODE_LENGTH);
        int codeTtlSeconds = parsePositive(c.get(CODE_TTL_SECONDS), DEFAULT_CODE_TTL_SECONDS);
        int maxAttempts = parsePositive(c.get(MAX_ATTEMPTS), DEFAULT_MAX_ATTEMPTS);
        int resendCooldownSeconds = parseNonNegativeOrDefault(c.get(RESEND_COOLDOWN_SECONDS), DEFAULT_RESEND_COOLDOWN_SECONDS);
        int maxSendsPerHour = parseNonNegativeOrDefault(c.get(MAX_SENDS_PER_HOUR), DEFAULT_MAX_SENDS_PER_HOUR);
        return new VerifyEmailCodeSettings(
                codeLength,
                codeTtlSeconds,
                maxAttempts,
                resendCooldownSeconds,
                maxSendsPerHour);
    }

    public Duration codeTtl() {
        return Duration.ofSeconds(codeTtlSeconds);
    }

    public Duration resendCooldown() {
        return Duration.ofSeconds(resendCooldownSeconds);
    }

    private static int parseInt(String value, int fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parsePositive(String value, int fallback) {
        int parsed = parseInt(value, fallback);
        return parsed > 0 ? parsed : fallback;
    }

    private static int parseNonNegativeOrDefault(String value, int fallback) {
        int parsed = parseInt(value, fallback);
        return parsed < 0 ? fallback : parsed;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
