package com.rbatisti.trustchain.validation;

import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;

import java.security.cert.X509Certificate;

public class ValidationService {
    // Precisa implementar a verificacao de revogacao
    public boolean verifySign(X509Certificate certificate, CMSSignedData signedData) {
        SignerInformationVerifier verifier = generateVerifier(certificate);
        SignerInformation signerInformation = getInfo(signedData);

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
