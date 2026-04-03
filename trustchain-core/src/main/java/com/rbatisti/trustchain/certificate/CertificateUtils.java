package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

public class CertificateUtils {
    private CertificateUtils() {}

    /**
     * Serializes an X.509 certificate to a PEM-encoded string (in memory).
     *
     * @param certificate The certificate to serialize.
     * @return PEM string representation.
     * @throws RuntimeException if encoding fails.
     */
    public static String toPem(X509Certificate certificate) {
        try {
            StringWriter sw = new StringWriter();
            try (org.bouncycastle.util.io.pem.PemWriter writer =
                         new org.bouncycastle.util.io.pem.PemWriter(sw)) {
                writer.writeObject(new org.bouncycastle.util.io.pem.PemObject(
                        "CERTIFICATE", certificate.getEncoded()));
            }
            return sw.toString();
        } catch (Exception e) {
            throw new RuntimeException("Failed to serialize certificate to PEM", e);
        }
    }

    /**
     * Parses a PEM-encoded X.509 certificate from an in-memory string.
     *
     * @param pem PEM string (with or without headers).
     * @return The parsed {@link X509Certificate}.
     * @throws RuntimeException if parsing fails.
     */
    public static X509Certificate parsePem(String pem) {
        try {
            CertificateFactory cf = CertificateFactory.getInstance(Constants.CERTIFICATE_FORMAT);
            return (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
        } catch (CertificateException e) {
            throw new RuntimeException("Failed to parse PEM certificate", e);
        }
    }
}
