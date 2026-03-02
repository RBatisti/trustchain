package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.signature.SignatureIOService;
import com.rbatisti.trustchain.validation.ValidationResult;
import com.rbatisti.trustchain.validation.ValidationService;
import org.bouncycastle.cms.CMSSignedData;

import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;

public class Validation {
    public static void execute() {
        try {
            X509Certificate certificate = CertificateIOService.readCertificate(Constants.USER_CERTIFICATE_PATH);
            CMSSignedData signedData = SignatureIOService.readSignature(Constants.SIGNATURE_PATH);
            X509CRL crl = RevocationIOService.readCRL(Constants.CRL_PATH);

            ValidationService validationService = new ValidationService();
            if (validationService.verifySign(certificate, signedData, crl) == ValidationResult.VALID) {
                System.out.println("✅ valid signature");
            } else{
                System.out.println("❌ invalid signature");
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

    }
}
