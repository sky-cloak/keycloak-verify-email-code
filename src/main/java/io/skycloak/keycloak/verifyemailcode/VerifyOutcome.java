package io.skycloak.keycloak.verifyemailcode;

/**
 * Result of checking a submitted code together with the updated challenge state to persist.
 */
public record VerifyOutcome(VerifyResult result, CodeChallenge challenge) {

    public boolean valid() {
        return result == VerifyResult.VALID;
    }
}
