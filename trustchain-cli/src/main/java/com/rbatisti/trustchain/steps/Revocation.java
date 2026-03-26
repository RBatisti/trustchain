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
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class Revocation {
    public static void execute() {
        try {
            CertificateRepository certificateRepository = CertificateRepository.getInstance();

            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH
            );

            X509Certificate intermediaryCertificate = certificateRepository.getCertificate(
                    new X500Principal(Constants.INTERMEDIARY_NAME)
            );

            X509CRL crl = RevocationIOService.readCRL(Constants.CRL_PATH);
            Set<? extends X509CRLEntry> revokedCertificates = crl.getRevokedCertificates();

            if (revokedCertificates != null) {
                for (X509CRLEntry entry : revokedCertificates) {
                    System.out.println(entry.getSerialNumber());
                }
            }

            Set<BigInteger> serialsRevoked = new HashSet<>(List.of(Constants.USER_SERIAL_NUMBER));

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
