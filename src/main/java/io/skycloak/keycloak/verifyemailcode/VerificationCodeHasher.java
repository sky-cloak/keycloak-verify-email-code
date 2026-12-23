package io.skycloak.keycloak.verifyemailcode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Salted SHA-256 hashing and constant-time comparison for verification codes.
 * Plain codes are never stored or logged.
 */
public final class VerificationCodeHasher {

    private static final String ALGORITHM = "SHA-256";
    private static final byte SEPARATOR = ':';
    private static final HexFormat HEX = HexFormat.of();

    private VerificationCodeHasher() {
    }

    public static String hash(String code, String saltHex) {
        return HEX.formatHex(hashBytes(code, saltHex));
    }

    /**
     * Compares a candidate code against a stored salt and hash in constant time.
     */
    public static boolean matches(String candidateCode, String saltHex, String expectedHashHex) {
        if (candidateCode == null || candidateCode.isEmpty()
                || saltHex == null || saltHex.isBlank()
                || expectedHashHex == null || expectedHashHex.isBlank()) {
            return false;
        }
        byte[] expectedBytes;
        byte[] candidateBytes;
        try {
            expectedBytes = HEX.parseHex(expectedHashHex.trim());
            candidateBytes = hashBytes(candidateCode, saltHex);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return MessageDigest.isEqual(candidateBytes, expectedBytes);
    }

    private static byte[] hashBytes(String code, String saltHex) {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(saltHex, "saltHex");
        if (saltHex.isBlank()) {
            throw new IllegalArgumentException("saltHex must not be blank");
        }
        byte[] saltBytes = HEX.parseHex(saltHex.trim());
        MessageDigest digest = sha256();
        digest.update(saltBytes);
        digest.update(SEPARATOR);
        digest.update(code.getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance(ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Missing " + ALGORITHM + " message digest", e);
        }
    }
}
