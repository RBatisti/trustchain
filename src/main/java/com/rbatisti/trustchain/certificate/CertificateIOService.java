package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;

import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/**
 * Utility service for reading and writing X.509 certificates to and from the file system.
 * Handles the serialization and deserialization of certificates using the Bouncy Castle API.
 */
public class CertificateIOService {

    /**
     * Serializes an X.509 certificate and writes it to the specified file path.
     * @param certificate The X.509 certificate to be saved.
     * @param path        The destination file path on the file system.
     * @throws RuntimeException If an error occurs during certificate encoding or file I/O operations.
     */
    public static void saveCertificate(X509Certificate certificate, String path) {

        try {
            CryptoUtils.saveFile(
                    "CERTIFICATE",
                    certificate.getEncoded(),
                    path
            );
        } catch (CertificateEncodingException e) {
            throw new RuntimeException("Failed to encode the certificate prior to saving", e);
        } catch (IOException e) {
            throw new RuntimeException("Failed to write the certificate to the file system", e);
        }
    }

    /**
     * Reads a serialized X.509 certificate from the specified file path and reconstructs it into an object.
     *
     * @param path The file path from which to read the certificate data.
     * @return The reconstructed {@link X509Certificate} object.
     * @throws RuntimeException If an error occurs during file I/O operations or certificate parsing.
     */
    public static X509Certificate readCertificate(String path) {

        try {
            byte[] content = CryptoUtils.readFile(path);
            X509CertificateHolder certificateHolder = new X509CertificateHolder(content);
            JcaX509CertificateConverter converter = new JcaX509CertificateConverter();

            return converter.getCertificate(certificateHolder);
        } catch (IOException | CertificateException e) {
            throw new RuntimeException("Failed to read or parse the certificate from path: " + path, e);
        }

    }
}
