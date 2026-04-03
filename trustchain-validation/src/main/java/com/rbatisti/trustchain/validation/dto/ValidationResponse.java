package com.rbatisti.trustchain.validation.dto;

import com.rbatisti.trustchain.utils.Utils;
import com.rbatisti.trustchain.validation.model.ValidationResult;

import java.security.cert.X509Certificate;
import java.time.Instant;

public class ValidationResponse {

    private final boolean valid;
    private final ValidationResult result;
    private final String message;
    private final String signerSubjectDn;
    private final String signerSerialNumber;
    private final String issuerDn;
    private final Instant signingTime;
    private final Instant certValidFrom;
    private final Instant certValidUntil;

    private ValidationResponse(boolean valid, ValidationResult result, String message,
                               String signerSubjectDn, String signerSerialNumber, String issuerDn,
                               Instant signingTime, Instant certValidFrom, Instant certValidUntil) {
        this.valid = valid;
        this.result = result;
        this.message = message;
        this.signerSubjectDn = signerSubjectDn;
        this.signerSerialNumber = signerSerialNumber;
        this.issuerDn = issuerDn;
        this.signingTime = signingTime;
        this.certValidFrom = certValidFrom;
        this.certValidUntil = certValidUntil;
    }

    public static ValidationResponse of(ValidationResult result, X509Certificate cert, Instant signingTime) {
        String subjectDn   = cert != null ? cert.getSubjectX500Principal().getName() : null;
        String serial      = cert != null ? Utils.toHexSerial(cert.getSerialNumber()) : null;
        String issuerDn    = cert != null ? cert.getIssuerX500Principal().getName() : null;
        Instant validFrom  = cert != null ? cert.getNotBefore().toInstant() : null;
        Instant validUntil = cert != null ? cert.getNotAfter().toInstant() : null;

        return new ValidationResponse(
                result == ValidationResult.VALID, result, messageFor(result),
                subjectDn, serial, issuerDn, signingTime, validFrom, validUntil);
    }

    private static String messageFor(ValidationResult result) {
        return switch (result) {
            case VALID                                           -> "Signature is valid.";
            case NO_SIGNERS_FOUND                               -> "No signers found in the signature file.";
            case INVALID_CRYPTOGRAPHIC_SIGNATURE                -> "Cryptographic signature verification failed.";
            case MISSING_SIGNING_TIME                           -> "Signing time attribute is missing from the signature.";
            case CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING -> "Certificate was not valid at the time of signing.";
            case CRL_ISSUER_MISMATCH                            -> "CRL issuer does not match the certificate issuer.";
            case CRL_SIGNATURE_INVALID                          -> "CRL signature could not be verified against the issuing CA.";
            case CRL_EXPIRED_AT_SIGNING_TIME                    -> "The CRL was expired at the time of signing.";
            case CERTIFICATE_REVOKED_BEFORE_SIGNING             -> "Certificate was revoked before the signature was created.";
            case CERTIFICATE_CHAIN_INVALID                      -> "Certificate chain could not be verified up to a trusted root.";
            case CERTIFICATE_NOT_FOUND                          -> "Signer certificate was not found in the repository.";
            case CRL_NOT_AVAILABLE                              -> "No CRL available for the certificate issuer.";
        };
    }

    public boolean isValid()               { return valid; }
    public ValidationResult getResult()    { return result; }
    public String getMessage()             { return message; }
    public String getSignerSubjectDn()     { return signerSubjectDn; }
    public String getSignerSerialNumber()  { return signerSerialNumber; }
    public String getIssuerDn()            { return issuerDn; }
    public Instant getSigningTime()        { return signingTime; }
    public Instant getCertValidFrom()      { return certValidFrom; }
    public Instant getCertValidUntil()     { return certValidUntil; }
}
