package com.rbatisti.trustchain.hash;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Service responsible for generating cryptographic hashes
 * using a configurable message digest algorithm.
 *
 * <p>This class provides a method to compute the hash of a given
 * byte array and return its hexadecimal representation.</p>
 */
public class HashService {
    private final String algorithm;

    public HashService(String algorithm) {
        this.algorithm = algorithm;
    }

    /**
     * Computes the cryptographic hash of the given content and returns
     * its hexadecimal representation.
     *
     * @param content the data to be hashed
     * @return the hexadecimal string representation of the hash
     * @throws NoSuchAlgorithmException if the specified algorithm is not available
     */
    public String hexHash(byte[] content) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance(this.algorithm);
        byte[] hash = md.digest(content);
        return HexFormat.of().formatHex(hash);
    }
}
