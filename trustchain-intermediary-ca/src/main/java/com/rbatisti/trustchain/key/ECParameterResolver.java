package com.rbatisti.trustchain.key;

import java.security.spec.ECGenParameterSpec;

public class ECParameterResolver {
    /**
     * Resolves an {@link ECGenParameterSpec} based on a supported EC key size.
     *
     * <p>Currently supported key sizes:</p>
     * <ul>
     *     <li>256 bits - secp256r1 (NIST P-256)</li>
     *     <li>384 bits - secp384r1 (NIST P-384)</li>
     *     <li>521 bits - secp521r1 (NIST P-521)</li>
     * </ul>
     *
     * @param keySize the desired elliptic curve key size
     * @return the corresponding {@link ECGenParameterSpec}
     * @throws IllegalArgumentException if the key size is not supported
     */
    protected static ECGenParameterSpec resolveECSpec(int keySize) {
        return switch (keySize) {
            case 256 -> new ECGenParameterSpec("secp256r1");
            case 384 -> new ECGenParameterSpec("secp384r1");
            case 521 -> new ECGenParameterSpec("secp521r1");
            default -> throw new IllegalArgumentException("Unsupported EC key size: " + keySize);
        };
    }
}
