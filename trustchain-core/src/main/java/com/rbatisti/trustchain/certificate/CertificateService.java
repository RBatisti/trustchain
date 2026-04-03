package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Date;

public class CertificateService {

    public X509Certificate generateCertificate(
            CertificateProfile profile,
            PublicKey subjectPublicKey,
            PrivateKey issuerPrivateKey,
            String subjectName,
            String issuerName,
            int validityDays
    ) {
        return build(
                profile,
                subjectPublicKey,
                issuerPrivateKey,
                new BigInteger(128, new SecureRandom()),
                subjectName,
                issuerName,
                validityDays
        );
    }

    public X509Certificate generateCertificate(
            CertificateProfile profile,
            PublicKey subjectPublicKey,
            PrivateKey issuerPrivateKey,
            BigInteger serialNumber,
            String subjectName,
            String issuerName,
            int validityDays
    ) {
        return build(profile, subjectPublicKey, issuerPrivateKey, serialNumber, subjectName, issuerName, validityDays);
    }

    private X509Certificate build(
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

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(subjectPublicKey.getEncoded());

            X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                    new X500Name(issuerName),
                    serialNumber,
                    startDate,
                    calendar.getTime(),
                    new X500Name(subjectName),
                    keyInfo
            );

            profile.applyExtensions(builder);

            ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(issuerPrivateKey);
            X509CertificateHolder holder = builder.build(signer);

            return new JcaX509CertificateConverter().getCertificate(holder);

        } catch (Exception e) {
            throw new RuntimeException("Failed to generate X.509 certificate", e);
        }
    }

    public static String toPem(X509Certificate cert) throws Exception {
        StringWriter sw = new StringWriter();
        try (PemWriter writer = new PemWriter(sw)) {
            writer.writeObject(new PemObject("CERTIFICATE", cert.getEncoded()));
        }
        return sw.toString();
    }
}
