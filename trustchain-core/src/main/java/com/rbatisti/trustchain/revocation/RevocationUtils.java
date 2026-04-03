package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;

public class RevocationUtils {
    private RevocationUtils() {}

    /**
     * Serializes an X509CRL to a PEM-encoded string (in memory).
     *
     * @param crl The CRL to serialize.
     * @return PEM string representation.
     * @throws CRLException if the CRL cannot be encoded.
     * @throws IOException  if writing to the string buffer fails.
     */
    public static String toPem(X509CRL crl) throws CRLException, IOException {
        StringWriter sw = new StringWriter();
        try (PemWriter writer = new PemWriter(sw)) {
            writer.writeObject(new PemObject(Constants.CRL_DESCRIPTION, crl.getEncoded()));
        }
        return sw.toString();
    }

    /**
     * Parses a PEM-encoded string and converts it into an X509CRL instance.
     *
     * @param pem The PEM string containing the CRL.
     * @return The parsed X509CRL object.
     * @throws IOException           if reading the PEM content fails.
     * @throws CRLException          if the CRL content is invalid or cannot be parsed.
     * @throws CertificateException  if the certificate factory cannot be instantiated.
     */
    public static X509CRL parsePem(String pem)
            throws IOException, CRLException, CertificateException {

        try (PemReader reader = new PemReader(new StringReader(pem))) {
            PemObject pemObject = reader.readPemObject();

            if (pemObject == null) {
                throw new CRLException("Invalid PEM content");
            }

            byte[] content = pemObject.getContent();

            CertificateFactory cf = CertificateFactory.getInstance(Constants.CERTIFICATE_FORMAT);
            return (X509CRL) cf.generateCRL(new ByteArrayInputStream(content));
        }
    }
}
