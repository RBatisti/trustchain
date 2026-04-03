package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.utils.Utils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;

/**
 * Service responsible for Input/Output operations related to Certificate Revocation Lists (CRLs).
 */
public class RevocationIOService {
    private static final String CRL_DESCRIPTION = "X509 CRL";

    /**
     * Saves an X509CRL object to a file.
     *
     * @param crl  The CRL to be saved.
     * @param path The destination file path.
     * @throws CRLException If an encoding error occurs with the CRL structure.
     * @throws IOException  If an I/O error occurs during the write operation to the file system.
     */
    public static void saveCRL(X509CRL crl, String path) throws CRLException, IOException {
        Utils.saveFile(CRL_DESCRIPTION, crl.getEncoded(), path);
    }

    /**
     * Reads an X509CRL from a file system path.
     *
     * @param path The file path of the CRL.
     * @return The parsed X509CRL object.
     * @throws IOException          If an I/O error occurs while reading the file.
     * @throws CertificateException If the CertificateFactory cannot be instantiated with the provided format.
     * @throws CRLException         If the file content cannot be parsed into a valid X.509 CRL.
     */
    public static X509CRL readCRL(String path) throws IOException, CertificateException, CRLException {
        byte[] crlBytes = Utils.readFile(path);

        CertificateFactory factory = CertificateFactory.getInstance(Constants.CERTIFICATE_FORMAT);

        try (InputStream inputStream = new ByteArrayInputStream(crlBytes)) {
            return (X509CRL) factory.generateCRL(inputStream);
        }
    }
}
