package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.revocation.RevocationService;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.text.Bidi;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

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
