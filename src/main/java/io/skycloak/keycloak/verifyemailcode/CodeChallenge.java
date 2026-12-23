package io.skycloak.keycloak.verifyemailcode;

import java.security.SecureRandom;
import java.util.Objects;

/**
 * Immutable verification code challenge kept in the authentication session.
 * Holds only the random salt, the salted hash, timestamps, wrong-try count and consumed flag;
 * the plain code is never retained.
 */
public record CodeChallenge(
        String salt,
        String hash,
        long issuedAtEpochSeconds,
        long expiresAtEpochSeconds,
        int failedAttempts,
        boolean consumed) {

    public CodeChallenge {
        Objects.requireNonNull(salt, "salt");
        Objects.requireNonNull(hash, "hash");
        if (failedAttempts < 0) {
            failedAttempts = 0;
        }
    }

    public static CodeChallenge issue(String plainCode, long nowSeconds, VerifyEmailCodeSettings settings) {
        return issue(plainCode, nowSeconds, settings, new SecureRandom());
    }

    public static CodeChallenge issue(
            String plainCode,
            long nowSeconds,
            VerifyEmailCodeSettings settings,
            SecureRandom random) {
        Objects.requireNonNull(plainCode, "plainCode");
        Objects.requireNonNull(settings, "settings");
        Objects.requireNonNull(random, "random");
        String salt = VerificationCodeGenerator.generateSalt(random);
        String hash = VerificationCodeHasher.hash(plainCode, salt);
        long expiresAt = nowSeconds + settings.codeTtlSeconds();
        return new CodeChallenge(salt, hash, nowSeconds, expiresAt, 0, false);
    }

    public boolean isExpired(long nowSeconds) {
        return nowSeconds >= expiresAtEpochSeconds;
    }

    public boolean isExhausted(int maxAttempts) {
        return failedAttempts >= Math.max(1, maxAttempts);
    }

    public boolean isVoid(int maxAttempts) {
        return consumed || isExhausted(maxAttempts);
    }

    public long resendAvailableInSeconds(long nowSeconds, int cooldownSeconds) {
        if (cooldownSeconds <= 0) {
            return 0L;
        }
        long remaining = (issuedAtEpochSeconds + cooldownSeconds) - nowSeconds;
        return Math.max(0L, remaining);
    }

    public boolean canResend(long nowSeconds, int cooldownSeconds) {
        return resendAvailableInSeconds(nowSeconds, cooldownSeconds) == 0L;
    }

    /**
     * Checks a submitted code against this challenge.
     * Single use, exhausted-attempt refusal and expiry are enforced before comparing the hash.
     */
    public VerifyOutcome verify(String submittedCode, long nowSeconds, VerifyEmailCodeSettings settings) {
        Objects.requireNonNull(settings, "settings");
        if (consumed) {
            return new VerifyOutcome(VerifyResult.ALREADY_USED, this);
        }
        if (isExhausted(settings.maxAttempts())) {
            return new VerifyOutcome(VerifyResult.MAX_ATTEMPTS, this);
        }
        if (isExpired(nowSeconds)) {
            return new VerifyOutcome(VerifyResult.EXPIRED, this);
        }
        String candidate = submittedCode == null ? "" : submittedCode.trim();
        if (VerificationCodeHasher.matches(candidate, salt, hash)) {
            CodeChallenge used = new CodeChallenge(
                    salt,
                    hash,
                    issuedAtEpochSeconds,
                    expiresAtEpochSeconds,
                    failedAttempts,
                    true);
            return new VerifyOutcome(VerifyResult.VALID, used);
        }
        int nextAttempts = failedAttempts + 1;
        CodeChallenge updated = new CodeChallenge(
                salt,
                hash,
                issuedAtEpochSeconds,
                expiresAtEpochSeconds,
                nextAttempts,
                false);
        VerifyResult result = nextAttempts >= settings.maxAttempts()
                ? VerifyResult.MAX_ATTEMPTS
                : VerifyResult.INVALID_CODE;
        return new VerifyOutcome(result, updated);
    }

    @Override
    public String toString() {
        return "CodeChallenge[issuedAtEpochSeconds=" + issuedAtEpochSeconds
                + ", expiresAtEpochSeconds=" + expiresAtEpochSeconds
                + ", failedAttempts=" + failedAttempts
                + ", consumed=" + consumed + "]";
    }
}
