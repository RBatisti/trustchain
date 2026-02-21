package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class RevocationService {
    private X509CRL crl;
    private PrivateKey privateKey;
    private X509Certificate certificate;
    private List<Integer> revokedSerials;


    public RevocationService (
            PrivateKey acPrivateKey,
            X509Certificate acCertificate
    ) {
        this.privateKey = acPrivateKey;
        this.certificate = acCertificate;
        this.revokedSerials = new ArrayList<>();
    }

    public RevocationService (
            PrivateKey acPrivateKey,
            X509Certificate acCertificate,
            X509CRL crl
    ) {
        this.crl = crl;
        this.privateKey = acPrivateKey;
        this.certificate = acCertificate;
        this.revokedSerials = new ArrayList<>();
    }

    public void addRevocationSerials(List<Integer> revokedSerials) {
        this.revokedSerials.addAll(revokedSerials);
    }

    public X509CRL generateCRL() throws Exception {

        X500Name issuer = new X500Name(certificate.getSubjectX500Principal().getName());

        Date now = new Date();
        Date nextUpdate = new Date(now.getTime() + 7L * 24 * 60 * 60 * 1000);

        X509v2CRLBuilder crlBuilder = new X509v2CRLBuilder(issuer, now);
        crlBuilder.setNextUpdate(nextUpdate);

        if (crl != null && crl.getRevokedCertificates() != null) {
            for (X509CRLEntry entry : crl.getRevokedCertificates()) {
                crlBuilder.addCRLEntry(
                        entry.getSerialNumber(),
                        entry.getRevocationDate(),
                        entry.getRevocationReason().ordinal()
                );
            }
        }

        for (int serial : revokedSerials) {
            crlBuilder.addCRLEntry(BigInteger.valueOf(serial), now, CRLReason.privilegeWithdrawn);
        }

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(privateKey);

        X509CRLHolder crlHolder = crlBuilder.build(signer);

        return new JcaX509CRLConverter().getCRL(crlHolder);
    }
}
