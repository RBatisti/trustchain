package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;

import java.io.IOException;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Utility class responsible for persisting and loading cryptographic keys.
 * <p>
 *     Private keys are stored using PKCS#8 encoding.
 * </p>
 * <p>
 *     Public keys are stored using X.509 encoding.
 * </p>
 */
public class KeyIOService {
    private static final String PRIVATE_KEY_DESCRIPTION = "PRIVATE KEY";
    public static final String PUBLIC_KEY_DESCRIPTION = "PUBLIC KEY";

    /**
     * Returns a {@link KeyFactory} instance configured with {@link Constants#KEY_ALGORITHM}.
     *
     * @return a KeyFactory for the configured algorithm
     * @throws NoSuchAlgorithmException if the algorithm is not available
     *                                  in the current security provider
     */
    private static KeyFactory getFactory() throws NoSuchAlgorithmException {
        return KeyFactory.getInstance(Constants.KEY_ALGORITHM);
    }

    /**
     * Saves a cryptographic key to disk.
     *
     * @param key  the key to be saved
     * @param path the destination file path
     * @throws IOException if an I/O error occurs
     * @throws IllegalArgumentException if the key type is not supported
     */
    public static void save(Key key, String path) throws IOException {
        String type;
        if (key instanceof PrivateKey) {
            type = PRIVATE_KEY_DESCRIPTION;
        } else if (key instanceof PublicKey) {
            type = PUBLIC_KEY_DESCRIPTION;
        } else {
            throw new IllegalArgumentException("Key not supported");
        }

        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new IllegalStateException("Key encoding not supported");
        }

        CryptoUtils.saveFile(type, encoded, path);
    }

    /**
     * Reads a private key from disk.
     *
     * @param keyPath path to the key file
     * @return reconstructed PrivateKey
     * @throws IOException if file reading fails
     * @throws GeneralSecurityException if key reconstruction fails
     */
    public static PrivateKey readPrivateKey(String keyPath) throws GeneralSecurityException, IOException {

        byte[] content = CryptoUtils.readFile(keyPath);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(content);
        KeyFactory factory = getFactory();

        return factory.generatePrivate(keySpec);
    }

    /**
     * Reads a public key from disk.
     *
     * @param keyPath path to the key file
     * @return reconstructed PublicKey
     * @throws IOException if file reading fails
     * @throws GeneralSecurityException if key reconstruction fails
     */
    public static PublicKey readPublicKey(String keyPath) throws GeneralSecurityException, IOException {

        byte[] content = CryptoUtils.readFile(keyPath);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(content);
        KeyFactory factory = getFactory();

        return factory.generatePublic(keySpec);
    }
}
