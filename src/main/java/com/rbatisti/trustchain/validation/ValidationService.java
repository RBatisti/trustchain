package com.rbatisti.trustchain.validation;

import com.rbatisti.trustchain.certificate.CertificateRepository;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;

import java.security.cert.*;
import java.util.Collection;
import java.util.Date;

public class ValidationService {

    /**
     * Verifies a CMS-signed data package against a provided public certificate and CRL.
     * Performs historical validation (checks validity at the exact time of signing).
     *
     * @param certificate The signer's public X.509 certificate.
     * @param signedData  The CMS signature package to be verified.
     * @param crl         The Certificate Revocation List to check for revoked serials.
     * @return A ValidationResult enum indicating success or the specific reason for failure.
     * @throws OperatorCreationException If the cryptographic verifier cannot be built.
     */
    public ValidationResult verifySign(X509Certificate certificate, CMSSignedData signedData, X509CRL crl)
            throws OperatorCreationException {

        if (!crl.getIssuerX500Principal().equals(certificate.getIssuerX500Principal())) {
            return ValidationResult.CRL_ISSUER_MISMATCH;
        }

        Collection<SignerInformation> signers = signedData.getSignerInfos().getSigners();
        if (signers.isEmpty()) {
            return ValidationResult.NO_SIGNERS_FOUND;
        }

        SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder().build(certificate);
        SignerInformation signerInformation = getInfo(signedData);

        try {
            if (!signerInformation.verify(verifier)) {
                return ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE;
            }
        } catch (CMSVerifierCertificateNotValidException e) {
            return ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING;
        } catch (CMSException e) {
            return ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE;
        }

        // Extract the declared signing time from the CMS attributes
        Date dateSigned = getSigningTime(signerInformation);
        if (dateSigned == null) {
            return ValidationResult.MISSING_SIGNING_TIME;
        }

        // Verify if the certificate was actively valid at the exact time of signing
        try {
            certificate.checkValidity(dateSigned);
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            return ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING;
        }

        // Ensure the provided CRL was up to date at the time of signing
        if (dateSigned.after(crl.getNextUpdate())) {
            return ValidationResult.CRL_EXPIRED_AT_SIGNING_TIME;
        }

        // Check certificate chain
        CertificateRepository certificateRepository = CertificateRepository.getInstance();
        if (!certificateRepository.isTrusted(certificate)) {
            return ValidationResult.CERTIFICATE_CHAIN_INVALID;
        }

        // Check if the certificate was revoked prior to or during the signing process
        X509CRLEntry entry = crl.getRevokedCertificate(certificate.getSerialNumber());

        if (entry != null) {
            Date dateRevocation = entry.getRevocationDate();

            if (!dateRevocation.after(dateSigned)) {
                return ValidationResult.CERTIFICATE_REVOKED_BEFORE_SIGNING;
            }
        }

        // If all checks pass, the signature is deemed valid
        return ValidationResult.VALID;
    }

    /**
     * Extracts the primary signer information from the CMS signed data package.
     * Note: This implementation assumes a single signer and retrieves the first one found.
     *
     * @param signedData The CMS package containing the digital signature.
     * @return The SignerInformation object representing the entity that signed the document.
     */
    private SignerInformation getInfo(CMSSignedData signedData) {
        return signedData.getSignerInfos().getSigners().iterator().next();
    }

    /**
     * Retrieves the declared signing time from the cryptographic attributes embedded in the signature.
     *
     * @param signerInformation The signer information containing the authenticated attributes.
     * @return The Date when the signature was created, or null if the attribute is missing.
     */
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
