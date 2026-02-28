package com.rbatisti.trustchain.keystore;

import com.rbatisti.trustchain.Constants;

import java.io.FileOutputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class KeyStoreFactory {
    public static void generatePkcs12(
            PrivateKey privateKey,
            X509Certificate certificate,
            String path,
            String alias,
            char[] password
    ) {

        // Create a KeyStore
        try {
            KeyStore keyStore = KeyStore.getInstance(Constants.REPOSITORY_FORMAT);
            keyStore.load(null);

            X509Certificate[] certificates = new X509Certificate[1];
            certificates[0] = certificate;

            keyStore.setKeyEntry(alias, privateKey, password, certificates);

            try (FileOutputStream fos = new FileOutputStream(path)) {
                keyStore.store(fos, password);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

    }
}
