package com.rbatisti.trustchain.validation;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;

import java.security.cert.*;
import java.util.Date;

public class ValidationService {
    public boolean verifySign(X509Certificate certificate, CMSSignedData signedData, X509CRL crl) {
        try {

            SignerInformationVerifier verifier = generateVerifier(certificate);
            SignerInformation signerInformation = getInfo(signedData);

            // Verify if the public key is correspondent
            if (!signerInformation.verify(verifier)) {
                return false;
            }

            // Verify the signed date
            Date dateSigned = getSigningTime(signerInformation);
            if (dateSigned == null) {
                return false;
            }

            // Verify if the certificate is up to date in signed date
            try {
                certificate.checkValidity(dateSigned);
            } catch (CertificateExpiredException | CertificateNotYetValidException e) {
                return false;
            }

            // Verify if crl is valid
            if (dateSigned.after(crl.getNextUpdate())) {
                return false;
            }

            // Verify if the certificate was revoked
            X509CRLEntry entry = crl.getRevokedCertificate(certificate.getSerialNumber());

            if (entry != null) {
                Date dateRevocation = entry.getRevocationDate();

                if (!dateRevocation.after(dateSigned)) {
                    return false;
                }
            }

            // If pass to all, it is valid
            return true;


        } catch (CMSException e) {
            throw new RuntimeException("It was not possible to verify (" + e.getMessage() + ")");
        }
    }

    private SignerInformationVerifier generateVerifier(X509Certificate certificate) {
        try {
            return new JcaSimpleSignerInfoVerifierBuilder().build(certificate);
        } catch (OperatorCreationException e) {
            throw new RuntimeException(e);
        }
    }

    private SignerInformation getInfo(CMSSignedData signedData) {
        return signedData.getSignerInfos().getSigners().iterator().next();
    }

    private Date getSigningTime(SignerInformation signerInformation) {
        AttributeTable signedAttributes = signerInformation.getSignedAttributes();
        if (signedAttributes == null) {
            return null;
        }

        Attribute signingTimeAttr = signedAttributes.get(CMSAttributes.signingTime);
        if (signingTimeAttr == null) {
            return null;
        }

        ASN1Encodable attrValue = signingTimeAttr.getAttrValues().getObjectAt(0);
        Time time = Time.getInstance(attrValue);

        return time.getDate();
    }
}
