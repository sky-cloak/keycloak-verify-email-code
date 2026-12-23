package io.skycloak.keycloak.verifyemailcode;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Generates numeric verification codes and per-code salts using {@link SecureRandom}.
 */
public final class VerificationCodeGenerator {

    static final int SALT_BYTES = 16;

    private static final SecureRandom DEFAULT_RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private VerificationCodeGenerator() {
    }

    public static String generateCode(int length) {
        return generateCode(length, DEFAULT_RANDOM);
    }

    public static String generateCode(int length, SecureRandom random) {
        Objects.requireNonNull(random, "random");
        if (length < VerifyEmailCodeSettings.MIN_CODE_LENGTH || length > VerifyEmailCodeSettings.MAX_CODE_LENGTH) {
            throw new IllegalArgumentException(
                    "Code length must be between "
                            + VerifyEmailCodeSettings.MIN_CODE_LENGTH
                            + " and "
                            + VerifyEmailCodeSettings.MAX_CODE_LENGTH);
        }
        StringBuilder code = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            code.append((char) ('0' + random.nextInt(10)));
        }
        return code.toString();
    }

    public static String generateSalt() {
        return generateSalt(DEFAULT_RANDOM);
    }

    public static String generateSalt(SecureRandom random) {
        Objects.requireNonNull(random, "random");
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        return HEX.formatHex(salt);
    }
}
