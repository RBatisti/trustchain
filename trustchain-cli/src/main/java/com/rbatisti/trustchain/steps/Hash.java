package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import com.rbatisti.trustchain.hash.HashService;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;

public class Hash {
    public static void execute() {

        try {
            HashService hashService = new HashService(Constants.HASH_ALGORITHM);

            byte[] content = CryptoUtils.readFile(Constants.TEXT_PATH);
            String hash = hashService.hexHash(content);
            CryptoUtils.saveFile(hash.getBytes(), Constants.HASH_PATH);

        } catch (NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException(e);
        }
    }
}
