package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.dto.CrlIntegrationDto.RevokedCertificateResponse;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

public class RevocationService {
    private final PrivateKey privateKey;
    private final X509Certificate caCertificate;

    public RevocationService(PrivateKey caPrivateKey, X509Certificate caCertificate) {
        this.privateKey = caPrivateKey;
        this.caCertificate = caCertificate;
    }

    public X509CRL generateCRL(List<RevokedCertificateResponse> revokedEntries, BigInteger crlNumber) throws Exception {
        Instant now = Instant.now();
        Instant nextUpdate = now.plus(Constants.CRL_VALIDITY, ChronoUnit.DAYS);

        JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(caCertificate, Date.from(now));
        crlBuilder.setNextUpdate(Date.from(nextUpdate));

        if (revokedEntries != null) {
            for (RevokedCertificateResponse entry : revokedEntries) {
                crlBuilder.addCRLEntry(
                        new BigInteger(entry.serialNumber, 16),
                        Date.from(entry.revocationDate),
                        entry.revocationReason
                );
            }
        }

        crlBuilder.addExtension(Extension.cRLNumber, false, new CRLNumber(crlNumber));

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(privateKey);
        X509CRLHolder crlHolder = crlBuilder.build(signer);

        return new JcaX509CRLConverter().getCRL(crlHolder);
    }

    public X509CRL generateCRL() throws Exception {
        return generateCRL(List.of(), BigInteger.ONE);
    }
}
