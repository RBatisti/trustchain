package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import com.rbatisti.trustchain.hash.HashService;

import java.security.NoSuchAlgorithmException;

public class Hash {
    public static void execute() {
        byte[] content = CryptoUtils.readFile(Constants.TEXT_PATH);

        try {
            HashService.generate(content, Constants.HASH_PATH);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
}
