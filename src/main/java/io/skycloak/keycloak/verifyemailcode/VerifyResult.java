package io.skycloak.keycloak.verifyemailcode;

/**
 * Outcome of verifying a submitted email verification code.
 */
public enum VerifyResult {
    VALID,
    INVALID_CODE,
    EXPIRED,
    MAX_ATTEMPTS,
    ALREADY_USED
}
