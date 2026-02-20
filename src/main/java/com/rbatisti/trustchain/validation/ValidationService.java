package com.rbatisti.trustchain.validation;

import com.rbatisti.trustchain.revocation.RevocationIOService;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;

import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;

public class ValidationService {
    public boolean verifySign(X509Certificate certificate, CMSSignedData signedData, X509CRL crl) {
        SignerInformationVerifier verifier = generateVerifier(certificate);
        SignerInformation signerInformation = getInfo(signedData);

        if (crl.isRevoked(certificate)) {
            return false;
        }

        try {
            return signerInformation.verify(verifier);
        } catch (CMSException e) {
            throw new RuntimeException("It was not possible to verify (" + e.getMessage() + ")");
        }
    }

    private SignerInformationVerifier generateVerifier(X509Certificate certificado) {
        try {
            return new JcaSimpleSignerInfoVerifierBuilder().build(certificado);
        } catch (OperatorCreationException e) {
            throw new RuntimeException(e);
        }
    }

    private SignerInformation getInfo(CMSSignedData assinatura) {
        return assinatura.getSignerInfos().getSigners().iterator().next();
    }
}
