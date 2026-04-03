package com.rbatisti.trustchain.validation.service;

import com.rbatisti.trustchain.validation.model.ValidationResult;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;

import javax.security.auth.x500.X500Principal;
import java.security.cert.*;
import java.util.Collection;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

public class ValidationService {

    /**
     * @param certLookup resolves a certificate by its Subject DN — production wires
     *                   this to the repository microservice; tests pass a local map.
     */
    public ValidationResult verifySign(
            X509Certificate certificate,
            CMSSignedData signedData,
            X509CRL crl,
            Function<X500Principal, Optional<X509Certificate>> certLookup)
            throws OperatorCreationException {

        if (!isTrusted(certificate, certLookup)) {
            return ValidationResult.CERTIFICATE_CHAIN_INVALID;
        }

        if (!crl.getIssuerX500Principal().equals(certificate.getIssuerX500Principal())) {
            return ValidationResult.CRL_ISSUER_MISMATCH;
        }

        Optional<X509Certificate> crlIssuerOpt = certLookup.apply(crl.getIssuerX500Principal());
        if (crlIssuerOpt.isEmpty()) {
            return ValidationResult.CERTIFICATE_CHAIN_INVALID;        }
        try {
            crl.verify(crlIssuerOpt.get().getPublicKey());
        } catch (Exception e) {
            return ValidationResult.CRL_SIGNATURE_INVALID;
        }

        Collection<SignerInformation> signers = signedData.getSignerInfos().getSigners();
        if (signers.isEmpty()) {
            return ValidationResult.NO_SIGNERS_FOUND;
        }

        SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder().build(certificate);
        SignerInformation signerInformation = signers.iterator().next();

        try {
            if (!signerInformation.verify(verifier)) {
                return ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE;
            }
        } catch (CMSVerifierCertificateNotValidException e) {
            return ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING;
        } catch (CMSException e) {
            return ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE;
        }

        Date dateSigned = getSigningTime(signerInformation);
        if (dateSigned == null) {
            return ValidationResult.MISSING_SIGNING_TIME;
        }

        try {
            certificate.checkValidity(dateSigned);
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            return ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING;
        }

        if (dateSigned.after(crl.getNextUpdate())) {
            return ValidationResult.CRL_EXPIRED_AT_SIGNING_TIME;
        }

        X509CRLEntry entry = crl.getRevokedCertificate(certificate.getSerialNumber());
        if (entry != null && !entry.getRevocationDate().after(dateSigned)) {
            return ValidationResult.CERTIFICATE_REVOKED_BEFORE_SIGNING;
        }

        return ValidationResult.VALID;
    }

    /**
     * Walks the certificate chain toward the root CA, verifying each cryptographic
     * link. Stops when it reaches a self-signed certificate and validates it as a
     * legitimate root CA (critical BasicConstraints + critical KeyUsage/keyCertSign).
     */
    private boolean isTrusted(X509Certificate certificate,
                              Function<X500Principal, Optional<X509Certificate>> certLookup) {
        if (certificate == null) return false;

        X509Certificate current = certificate;

        for (int depth = 0; depth < 10; depth++) {
            X500Principal subject = current.getSubjectX500Principal();
            X500Principal issuer  = current.getIssuerX500Principal();

            if (subject.equals(issuer)) {
                return isValidRootCa(current);
            }

            Optional<X509Certificate> parentOpt = certLookup.apply(issuer);
            if (parentOpt.isEmpty()) return false;

            X509Certificate parent = parentOpt.get();
            try {
                current.verify(parent.getPublicKey());
            } catch (Exception e) {
                return false;
            }

            current = parent;
        }

        return false;
    }

    private boolean isValidRootCa(X509Certificate certificate) {
        try {
            certificate.verify(certificate.getPublicKey());
        } catch (Exception e) {
            return false;
        }

        Set<String> criticalOids = certificate.getCriticalExtensionOIDs();
        if (criticalOids == null) return false;

        if (!criticalOids.contains("2.5.29.19") || certificate.getBasicConstraints() < 0) return false;

        boolean[] keyUsage = certificate.getKeyUsage();
        return criticalOids.contains("2.5.29.15") && keyUsage != null && keyUsage[5];
    }

    private Date getSigningTime(SignerInformation signerInformation) {
        AttributeTable signedAttributes = signerInformation.getSignedAttributes();
        if (signedAttributes == null) return null;

        Attribute signingTimeAttr = signedAttributes.get(CMSAttributes.signingTime);
        if (signingTimeAttr == null) return null;

        ASN1Encodable attrValue = signingTimeAttr.getAttrValues().getObjectAt(0);
        return Time.getInstance(attrValue).getDate();
    }
}
