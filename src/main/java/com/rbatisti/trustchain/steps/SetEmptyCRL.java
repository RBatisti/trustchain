package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateRepository;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.revocation.RevocationService;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Set;
import java.util.HashSet;

public class SetEmptyCRL {
    public static void execute() {
        try {
            CertificateRepository certificateRepository = CertificateRepository.getInstance();

            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH
            );

            X509Certificate intermediaryCertificate = certificateRepository.getCertificate(
                    new X500Principal(Constants.INTERMEDIARY_NAME)
            );

            Set<BigInteger> serialsRevoked = new HashSet<>();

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
