package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.core.CryptoUtils;

import java.io.IOException;
import java.security.*;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class KeyIOService {
    public static void save(Key key, String path) throws IOException {
        String type;
        if (key instanceof PrivateKey) {
            type = "PRIVATE KEY";
        } else if (key instanceof PublicKey) {
            type = "PUBLIC KEY";
        } else {
            throw new IllegalArgumentException("Key not supported");
        }

        CryptoUtils.saveFile(type, key.getEncoded(), path);
    }


    public static PrivateKey readPrivateKey(String caminhoChave, String algoritmo) {
        try {
            byte[] content = CryptoUtils.readFile(caminhoChave);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(content);
            KeyFactory factory = KeyFactory.getInstance(algoritmo);
            return factory.generatePrivate(keySpec);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }


    public static PublicKey readPublicKey(String caminhoChave, String algoritmo) {
        try {
            byte[] content = CryptoUtils.readFile(caminhoChave);
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(content);
            KeyFactory factory = KeyFactory.getInstance(algoritmo);
            return factory.generatePublic(keySpec);

        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }
}
