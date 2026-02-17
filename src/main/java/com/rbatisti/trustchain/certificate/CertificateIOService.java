package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.core.CryptoUtils;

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
}
