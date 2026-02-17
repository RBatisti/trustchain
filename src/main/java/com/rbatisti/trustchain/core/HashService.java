package com.rbatisti.trustchain.core;

import com.rbatisti.trustchain.Constants;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class HashService {
    public static void generate(byte[] content, String path) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance(Constants.HASH_ALGORITHM);
        byte[] contentHex = HexFormat.of().formatHex(content).getBytes();
        byte[] hash = md.digest(contentHex);
        try {
            CryptoUtils.saveFile(hash, path);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

}
