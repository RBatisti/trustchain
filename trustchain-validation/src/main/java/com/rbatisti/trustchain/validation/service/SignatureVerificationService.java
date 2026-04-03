package com.rbatisti.trustchain.validation.service;

import com.rbatisti.trustchain.utils.Utils;
import com.rbatisti.trustchain.validation.model.ValidationResult;
import com.rbatisti.trustchain.validation.client.RepositoryClient;
import com.rbatisti.trustchain.validation.dto.ValidationResponse;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.Optional;

@Service
public class SignatureVerificationService {

    private static final Logger log = LoggerFactory.getLogger(SignatureVerificationService.class);

    private final ValidationService validationService;
    private final RepositoryClient repositoryClient;

    public SignatureVerificationService(ValidationService validationService,
                                        RepositoryClient repositoryClient) {
        this.validationService = validationService;
        this.repositoryClient = repositoryClient;
    }

    public ValidationResponse verify(byte[] signatureBytes) {

        CMSSignedData signedData;
        try {
            signedData = new CMSSignedData(signatureBytes);
        } catch (CMSException e) {
            log.warn("Failed to parse signature file: {}", e.getMessage());
            return ValidationResponse.of(ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE, null, null);
        }

        Collection<SignerInformation> signers = signedData.getSignerInfos().getSigners();
        if (signers.isEmpty()) {
            return ValidationResponse.of(ValidationResult.NO_SIGNERS_FOUND, null, null);
        }

        SignerInformation signerInfo = signers.iterator().next();

        String serial = Utils.toHexSerial(signerInfo.getSID().getSerialNumber());
        Optional<X509Certificate> certOpt = repositoryClient.getCertificateBySerial(serial);
        if (certOpt.isEmpty()) {
            log.warn("Signer certificate not found in repository. Serial: {}", serial);
            return ValidationResponse.of(ValidationResult.CERTIFICATE_NOT_FOUND, null, null);
        }
        X509Certificate cert = certOpt.get();

        String issuerDn = cert.getIssuerX500Principal().getName();
        Optional<X509CRL> crlOpt = repositoryClient.getCrlByIssuerDn(issuerDn);
        if (crlOpt.isEmpty()) {
            log.warn("No CRL available for issuer: {}", issuerDn);
            return ValidationResponse.of(ValidationResult.CRL_NOT_AVAILABLE, cert, null);
        }

        ValidationResult result;
        try {
            result = validationService.verifySign(
                    cert,
                    signedData,
                    crlOpt.get(),
                    principal -> repositoryClient.getCertificateBySubjectDn(principal.getName())
            );
        } catch (Exception e) {
            log.error("Unexpected error during validation: {}", e.getMessage(), e);
            return ValidationResponse.of(ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE, cert, null);
        }

        Instant signingTime = extractSigningTime(signerInfo);
        log.info("Validation completed for serial {}. Result: {}", serial, result);
        return ValidationResponse.of(result, cert, signingTime);
    }

    private Instant extractSigningTime(SignerInformation signerInfo) {
        AttributeTable attributes = signerInfo.getSignedAttributes();
        if (attributes == null) return null;

        Attribute attr = attributes.get(CMSAttributes.signingTime);
        if (attr == null) return null;

        ASN1Encodable value = attr.getAttrValues().getObjectAt(0);
        Date date = Time.getInstance(value).getDate();
        return date.toInstant();
    }
}
