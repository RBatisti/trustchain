package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;

import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

public class CertificateIOService {

    public static void saveCertificate(X509Certificate certificate, String path) {

        try {
            CryptoUtils.saveFile(
                    "CERTIFICATE",
                    certificate.getEncoded(),
                    path
            );
        } catch (IOException ex) {
            throw new RuntimeException(ex + "Encoded error");
        } catch (CertificateEncodingException e) {
            throw new RuntimeException(e + "Save error");
        }

    }

    public static X509Certificate readCertificate(String path) {

        try {
            byte[] content = CryptoUtils.readFile(path);

            X509CertificateHolder certificateHolder = new X509CertificateHolder(content);

            JcaX509CertificateConverter converser = new JcaX509CertificateConverter();

            return converser.getCertificate(certificateHolder);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

    }
}
