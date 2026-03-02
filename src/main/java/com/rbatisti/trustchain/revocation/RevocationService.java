package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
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

/**
 * Service responsible for generating and updating Certificate Revocation Lists (CRLs).
 * It handles the merging of an existing CRL with new revocation requests.
 */
public class RevocationService {
    private X509CRL existingCrl;
    private final PrivateKey privateKey;
    private final X509Certificate caCertificate;
    private final Set<BigInteger> pendingRevocations = new HashSet<>();

    /**
     * Constructs a RevocationService for generating a new CRL from scratch.
     *
     * @param caPrivateKey  The private key of the Certificate Authority used to sign the CRL.
     * @param caCertificate The certificate of the Certificate Authority.
     */
    public RevocationService (PrivateKey caPrivateKey, X509Certificate caCertificate) {
        this.privateKey = caPrivateKey;
        this.caCertificate = caCertificate;
    }

    /**
     * Constructs a RevocationService for updating an existing CRL.
     *
     * @param caPrivateKey  The private key of the Certificate Authority used to sign the CRL.
     * @param caCertificate The certificate of the Certificate Authority.
     * @param crl           The existing CRL to be updated.
     */
    public RevocationService (PrivateKey caPrivateKey, X509Certificate caCertificate, X509CRL crl) {
        this(caPrivateKey, caCertificate);
        this.existingCrl = crl;
    }

    /**
     * Queues a set of certificate serial numbers to be revoked in the next CRL generation.
     *
     * @param serials A set of BigInteger representing the serial numbers to revoke.
     */
    public void addRevocationSerials(Set<BigInteger> serials) {
        if (serials != null) {
            this.pendingRevocations.addAll(serials);
        }
    }

    /**
     * Generates a new X.509 CRL containing both previously revoked certificates
     * and newly added revocations.
     *
     * @return A signed X509CRL object.
     * @throws Exception If an error occurs during CRL generation or signing.
     */
    public X509CRL generateCRL() throws Exception {
        Instant now = Instant.now();
        Instant nextUpdate = now.plus(Constants.CRL_VALIDITY, ChronoUnit.DAYS);

        JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(caCertificate, Date.from(now));
        crlBuilder.setNextUpdate(Date.from(nextUpdate));

        // Tracks serial numbers to prevent duplicate entries in the CRL
        Set<BigInteger> processedSerials = new HashSet<>();

        // Process and port entries from the existing CRL
        if (existingCrl != null && existingCrl.getRevokedCertificates() != null) {
            for (X509CRLEntry entry : existingCrl.getRevokedCertificates()) {
                BigInteger serial = entry.getSerialNumber();
                processedSerials.add(serial);

                crlBuilder.addCRLEntry(
                        serial,
                        entry.getRevocationDate(),
                        entry.getRevocationReason().ordinal()
                );
            }
        }

        // Add new revocation requests
        for (BigInteger serial : pendingRevocations) {
            if (!processedSerials.contains(serial)) {
                crlBuilder.addCRLEntry(serial, Date.from(now), CRLReason.privilegeWithdrawn);
                processedSerials.add(serial);
            }
        }

        // Handle the CRL Number extension
        BigInteger nextCrlNumber = BigInteger.ONE;
        if (existingCrl != null) {
            byte[] crlNumberExtBytes = existingCrl.getExtensionValue(Extension.cRLNumber.getId());

            if (crlNumberExtBytes != null) {
                ASN1Integer existingCrlNum = ASN1Integer.getInstance(
                        JcaX509ExtensionUtils.parseExtensionValue(crlNumberExtBytes)
                );
                nextCrlNumber = existingCrlNum.getValue().add(BigInteger.ONE);
            }
        }
        crlBuilder.addExtension(Extension.cRLNumber, false, new CRLNumber(nextCrlNumber));

        // Sign and build the final CRL
        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(privateKey);
        X509CRLHolder crlHolder = crlBuilder.build(signer);

        return new JcaX509CRLConverter().getCRL(crlHolder);
    }
}
