package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.revocation.RevocationService;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

public class Revocation {
    public static void execute() {
        try {
            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH
            );

            X509Certificate intermediaryCertificate = CertificateIOService.readCertificate(
                    Constants.INTERMEDIARY_CERTIFICATE_PATH
            );

            X509CRL crl = RevocationIOService.readCRL(Constants.CRL_PATH);

            List<Integer> serialsRevoked = new ArrayList<>(List.of(Constants.USER_SERIAL_NUMBER));

            RevocationService revocationService = new RevocationService(
                    intermediaryPrivateKey,
                    intermediaryCertificate,
                    crl
            );
            revocationService.addRevocationSerials(serialsRevoked);

            X509CRL newCrl = revocationService.generateCRL();

            RevocationIOService.saveCRL(newCrl, Constants.CRL_PATH);

        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
