package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateRepository;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.keystore.KeyStoreFactory;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class Keystore {
    public static void execute() {
        try {
            CertificateRepository certificateRepository = CertificateRepository.getInstance();

            // root
            PrivateKey rootPrivateKey = KeyIOService.readPrivateKey(
                    Constants.ROOT_PRIVATE_KEY_PATH
            );

            X509Certificate rootCertificate = certificateRepository.getCertificate(new X500Principal(Constants.ROOT_NAME));

            KeyStoreFactory.generatePkcs12(
                    rootPrivateKey,
                    rootCertificate,
                    Constants.ROOT_PKCS12_PATH,
                    Constants.ROOT_ALIAS,
                    Constants.ROOT_PASSWORD
            );

            // intermediary
            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH
            );

            X509Certificate intermediaryCertificate = certificateRepository.getCertificate(new X500Principal(Constants.INTERMEDIARY_NAME));

            KeyStoreFactory.generatePkcs12(
                    intermediaryPrivateKey,
                    intermediaryCertificate,
                    Constants.INTERMEDIARY_PKCS12_PATH,
                    Constants.INTERMEDIARY_ALIAS,
                    Constants.INTERMEDIARY_PASSWORD
            );

            // user
            PrivateKey userPrivateKey = KeyIOService.readPrivateKey(
                    Constants.USER_PRIVATE_KEY_PATH
            );

            X509Certificate userCertificate = certificateRepository.getCertificate(new X500Principal(Constants.USER_NAME));

            KeyStoreFactory.generatePkcs12(
                    userPrivateKey,
                    userCertificate,
                    Constants.USER_PKCS12_PATH,
                    Constants.USER_ALIAS,
                    Constants.USER_PASSWORD
            );
        } catch (IOException | GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }
}
