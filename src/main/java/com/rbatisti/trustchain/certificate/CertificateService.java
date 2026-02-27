package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Date;

/**
 * Service responsible for generating standard X.509 v3 certificates.
 * It uses the Bouncy Castle library to assemble the certificate structure, apply extensions,
 * and generate the cryptographic signature.
 */
public class CertificateService {

    /**
     * Generates and signs a new X.509 certificate.
     *
     * @param profile          The certificate profile (ROOT_CA, INTERMEDIARY_CA, or END_ENTITY) which dictates the applied extensions.
     * @param subjectPublicKey The public key that will be embedded into the certificate.
     * @param issuerPrivateKey The private key of the issuing authority used to sign the certificate.
     * @param serialNumber     The unique serial number assigned to the certificate.
     * @param subjectName      The X.500 Distinguished Name (DN) of the entity receiving the certificate.
     * @param issuerName       The X.500 Distinguished Name (DN) of the entity issuing the certificate.
     * @param validityDays     The number of days from the current date that the certificate will remain valid.
     * @return A signed {@link X509Certificate} object.
     * @throws RuntimeException If any error occurs during the certificate building or signing process.
     */
    public X509Certificate generateCertificate(
            CertificateProfile profile,
            PublicKey subjectPublicKey,
            PrivateKey issuerPrivateKey,
            BigInteger serialNumber,
            String subjectName,
            String issuerName,
            int validityDays
    ) {
        try {
            Date startDate = new Date();
            Calendar calendar = Calendar.getInstance();
            calendar.setTime(startDate);
            calendar.add(Calendar.DAY_OF_YEAR, validityDays);
            Date endDate = calendar.getTime();

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(subjectPublicKey.getEncoded());

            X509v3CertificateBuilder builder =
                    new X509v3CertificateBuilder(
                            new X500Name(issuerName),
                            serialNumber,
                            startDate,
                            endDate,
                            new X500Name(subjectName),
                            keyInfo
                    );

            profile.applyExtensions(builder);

            ContentSigner signer = new JcaContentSignerBuilder(
                    Constants.SIGNATURE_ALGORITHM).build(issuerPrivateKey);

            X509CertificateHolder holder = builder.build(signer);

            return new JcaX509CertificateConverter().getCertificate(holder);

        } catch (Exception e) {
            throw new RuntimeException("Failed to generate X.509 certificate", e);
        }
    }
}
