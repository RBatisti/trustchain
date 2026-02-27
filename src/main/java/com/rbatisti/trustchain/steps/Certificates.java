package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.key.KeyIOService;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

public class Certificates {
    public static void execute() {

        try {
            // Read root and intermediary private key
            PrivateKey rootPrivateKey = KeyIOService.readPrivateKey(
                    Constants.ROOT_PRIVATE_KEY_PATH
            );
            PrivateKey intermediaryPrivateKey = KeyIOService.readPrivateKey(
                    Constants.INTERMEDIARY_PRIVATE_KEY_PATH
            );

            // Read public keys
            PublicKey rootPublicKey = KeyIOService.readPublicKey(
                    Constants.ROOT_PUBLIC_KEY_PATH
            );
            PublicKey intermediaryPublicKey = KeyIOService.readPublicKey(
                    Constants.INTERMEDIARY_PUBLIC_KEY_PATH
            );
            PublicKey userPublicKey = KeyIOService.readPublicKey(
                    Constants.USER_PUBLIC_KEY_PATH
            );


            /// Talvez deixar o certificateService como static
            // create and save the certificates
            CertificateService certificateService = new CertificateService();

            X509Certificate root_certificate = certificateService.generateCertificate(
                    CertificateProfile.ROOT_CA,
                    rootPublicKey,
                    rootPrivateKey,
                    Constants.ROOT_SERIAL_NUMBER,
                    Constants.ROOT_NAME,
                    Constants.ROOT_NAME,
                    Constants.CERTIFICATE_VALIDITY
            );
            CertificateIOService.saveCertificate(root_certificate, Constants.ROOT_CERTIFICATE_PATH);

            X509Certificate intermediary_certificate = certificateService.generateCertificate(
                    CertificateProfile.INTERMEDIARY_CA,
                    intermediaryPublicKey,
                    rootPrivateKey,
                    Constants.INTERMEDIARY_SERIAL_NUMBER,
                    Constants.INTERMEDIARY_NAME,
                    Constants.ROOT_NAME,
                    Constants.CERTIFICATE_VALIDITY
            );
            CertificateIOService.saveCertificate(intermediary_certificate, Constants.INTERMEDIARY_CERTIFICATE_PATH);

            X509Certificate user_certificate = certificateService.generateCertificate(
                    CertificateProfile.END_ENTITY,
                    userPublicKey,
                    intermediaryPrivateKey,
                    Constants.USER_SERIAL_NUMBER,
                    Constants.USER_NAME,
                    Constants.INTERMEDIARY_NAME,
                    Constants.CERTIFICATE_VALIDITY
            );
            CertificateIOService.saveCertificate(user_certificate, Constants.USER_CERTIFICATE_PATH);


        } catch (IOException | GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }
}
