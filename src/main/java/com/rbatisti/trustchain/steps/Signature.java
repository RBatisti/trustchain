package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.key.KeyIOService;
import com.rbatisti.trustchain.signature.SignatureService;
import org.bouncycastle.cms.CMSSignedData;

import java.io.*;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class Signature {
    public static void execute() {
        try {


            X509Certificate userCertificate = CertificateIOService.readCertificate(Constants.USER_CERTIFICATE_PATH);

            PrivateKey userPrivateKey = KeyIOService.readPrivateKey(
                    Constants.USER_PRIVATE_KEY_PATH
            );

            SignatureService signatureService = new SignatureService(userCertificate, userPrivateKey);
            CMSSignedData signedData = signatureService.sign(Constants.HASH_PATH);

            try {
                signatureService.writeSignature(
                        new FileOutputStream(Constants.SIGNATURE_PATH),
                        signedData
                );
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
