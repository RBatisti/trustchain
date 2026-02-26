package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

public class RevocationService {
    private X509CRL existingCrl;
    private final PrivateKey privateKey;
    private final X509Certificate caCertificate;
    private final Set<Integer> revokedSerials = new HashSet<>();


    public RevocationService (
            PrivateKey acPrivateKey,
            X509Certificate acCertificate
    ) {
        this.privateKey = acPrivateKey;
        this.caCertificate = acCertificate;
    }

    public RevocationService (
            PrivateKey acPrivateKey,
            X509Certificate caCertificate,
            X509CRL crl
    ) {
        this.existingCrl = crl;
        this.privateKey = acPrivateKey;
        this.caCertificate = caCertificate;
    }

    public void addRevocationSerials(Set<Integer> serials) {
        if (serials != null) {
            this.revokedSerials.addAll(serials);
        }
    }

    public X509CRL generateCRL() throws Exception {
        Instant now = Instant.now();
        Instant nextUpdate = now.plus(7, ChronoUnit.DAYS);

        JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(caCertificate, Date.from(now));
        crlBuilder.setNextUpdate(Date.from(nextUpdate));

        if (existingCrl != null && existingCrl.getRevokedCertificates() != null) {
            for (X509CRLEntry entry : existingCrl.getRevokedCertificates()) {
                crlBuilder.addCRLEntry(
                        entry.getSerialNumber(),
                        entry.getRevocationDate(),
                        entry.getRevocationReason().ordinal()
                );
            }
        }

        for (int serial : revokedSerials) {
            crlBuilder.addCRLEntry(BigInteger.valueOf(serial), Date.from(now), CRLReason.privilegeWithdrawn);
        }

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(privateKey);

        X509CRLHolder crlHolder = crlBuilder.build(signer);

        return new JcaX509CRLConverter().getCRL(crlHolder);
    }
}
