package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.*;
import java.security.cert.CRLException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;

public class RevocationIOService {
    public static void saveCRL(X509CRL crl, String path) {
        try (JcaPEMWriter writer = new JcaPEMWriter(new FileWriter(path))) {
            writer.writeObject(crl);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public static X509CRL readCRL(String path) {
        try {
            byte[] content = CryptoUtils.readFile(path);

            CertificateFactory factory = CertificateFactory.getInstance(Constants.CERTIFICATE_FORMAT);

            try (InputStream inputStream = new ByteArrayInputStream(content)) {
                return (X509CRL) factory.generateCRL(inputStream);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

    }
}
