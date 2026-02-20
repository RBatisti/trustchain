package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;

import java.security.KeyPair;

public class Keys {
    public static void execute() {

        try {
            // generate root key
            KeyPair rootKey = KeyPairGeneratorService.generate(Constants.KEY_ALGORITHM, Constants.ROOT_KEY_SIZE);
            KeyIOService.save(rootKey.getPrivate(), Constants.ROOT_PRIVATE_KEY_PATH);
            KeyIOService.save(rootKey.getPublic(), Constants.ROOT_PUBLIC_KEY_PATH);

            // generate intermediary key
            KeyPair intermediaryKey = KeyPairGeneratorService.generate(Constants.KEY_ALGORITHM, Constants.INTERMEDIARY_KEY_SIZE);
            KeyIOService.save(intermediaryKey.getPrivate(), Constants.INTERMEDIARY_PRIVATE_KEY_PATH);
            KeyIOService.save(intermediaryKey.getPublic(), Constants.INTERMEDIARY_PUBLIC_KEY_PATH);

            // Generate to a user
            KeyPair userKey = KeyPairGeneratorService.generate(Constants.KEY_ALGORITHM, Constants.USER_KEY_SIZE);
            KeyIOService.save(userKey.getPrivate(), Constants.USER_PRIVATE_KEY_PATH);
            KeyIOService.save(userKey.getPublic(), Constants.USER_PUBLIC_KEY_PATH);

        } catch (Exception e) {
            throw new RuntimeException(e);
        }

    }
}
