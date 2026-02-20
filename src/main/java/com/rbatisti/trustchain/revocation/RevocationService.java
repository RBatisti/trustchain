package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.test.FixedSecureRandom;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

public class RevocationService {
    public X509CRL generateCRL(
            PrivateKey caPrivateKey,
            X509Certificate caCertificate,
            List<Integer> revokedSerials) throws Exception {

        X500Name issuer = new X500Name(caCertificate.getSubjectX500Principal().getName());

        Date now = new Date();
        Date nextUpdate = new Date(now.getTime() + 7L * 24 * 60 * 60 * 1000);

        X509v2CRLBuilder crlBuilder = new X509v2CRLBuilder(issuer, now);
        crlBuilder.setNextUpdate(nextUpdate);

        for (int serial : revokedSerials) {
            crlBuilder.addCRLEntry(BigInteger.valueOf(serial), now, CRLReason.privilegeWithdrawn);
        }

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(caPrivateKey);

        X509CRLHolder crlHolder = crlBuilder.build(signer);

        return new JcaX509CRLConverter().getCRL(crlHolder);
    }
}
