package com.rbatisti.trustchain.hash;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class HashService {
    public static void generate(byte[] content, String path) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance(Constants.HASH_ALGORITHM);
        byte[] hash = md.digest(content);
        try {
            CryptoUtils.saveFile(HexFormat.of().formatHex(hash).getBytes(), path);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

}
