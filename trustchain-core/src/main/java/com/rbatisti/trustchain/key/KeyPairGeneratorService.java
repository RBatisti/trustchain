package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.Constants;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;

public class KeyPairGeneratorService {
    /**
     * Generates an Elliptic Curve (EC) {@link KeyPair}
     *
     * @param keySize the EC key size in bits (e.g., 256, 384, 521)
     * @return a newly generated {@link KeyPair}
     * @throws RuntimeException if the key generation fails
     */
    public static KeyPair generate(int keySize) {

        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(Constants.KEY_ALGORITHM);

            ECGenParameterSpec spec = ECParameterResolver.resolveECSpec(keySize);
            generator.initialize(spec, new SecureRandom());

            return generator.generateKeyPair();

        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Error generating EC keys", e);
        }
    }
}
