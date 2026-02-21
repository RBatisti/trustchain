package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.revocation.RevocationService;

import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

public class SetEmptyCRL {
    public static void execute() {
        try {
            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH,
                    Constants.KEY_ALGORITHM
            );
            X509Certificate intermediaryCertificate = CertificateIOService.readCertificate(
                    Constants.INTERMEDIARY_CERTIFICATE_PATH
            );

            List<Integer> serialsRevoked = new ArrayList<>();

            RevocationService revocationService = new RevocationService(
                    intermediaryPrivateKey,
                    intermediaryCertificate
            );
            revocationService.addRevocationSerials(serialsRevoked);
            X509CRL crl = revocationService.generateCRL();

            RevocationIOService.saveCRL(crl, Constants.CRL_PATH);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
