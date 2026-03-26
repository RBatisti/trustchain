package com.rbatisti.trustchain.steps;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateRepository;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.signature.SignatureIOService;
import com.rbatisti.trustchain.validation.ValidationResult;
import com.rbatisti.trustchain.validation.ValidationService;
import org.bouncycastle.cms.CMSSignedData;

import javax.security.auth.x500.X500Principal;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;

public class Validation {
    public static void execute() {
        try {
            CertificateRepository certificateRepository = CertificateRepository.getInstance();
            X509Certificate certificate = certificateRepository.getCertificate(new X500Principal(Constants.USER_NAME));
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
