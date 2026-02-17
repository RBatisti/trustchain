package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.core.CryptoUtils;

import java.io.IOException;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class KeyPairGeneratorService {

    public static KeyPair generate(String algorithm, int keySize) {

        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm, "BC");

            if ("EC".equals(algorithm)) {
                ECGenParameterSpec especificacao = new ECGenParameterSpec(ECParameterResolver.curvaPorTamanho(keySize));
                generator.initialize(especificacao, new SecureRandom());}

            return generator.generateKeyPair();

        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException | NoSuchProviderException e) {
            throw new RuntimeException("Erro ao gerar par de chaves", e);
        }
    }

}
