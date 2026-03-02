package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.keystore.KeyStoreService;
import com.rbatisti.trustchain.signature.SignatureIOService;
import com.rbatisti.trustchain.signature.SignatureService;
import org.bouncycastle.cms.CMSSignedData;

import java.io.*;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class Signature {
    public static void execute() {
        try {

            KeyStoreService keyStoreService = new KeyStoreService(Constants.USER_PASSWORD);
            keyStoreService.open(Constants.USER_PKCS12_PATH);

            X509Certificate userCertificate = keyStoreService.getCertificate();
            PrivateKey userPrivateKey = keyStoreService.getKey();

            SignatureService signatureService = new SignatureService(userCertificate, userPrivateKey);
            CMSSignedData signedData = signatureService.sign(Constants.HASH_PATH, true);

            try {
                SignatureIOService.saveSignature(signedData, Constants.SIGNATURE_PATH);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
