package com.rbatisti.trustchain.validation;

/**
 * Represents the detailed outcome of a signature validation process.
 */
public enum ValidationResult {
    VALID,
    NO_SIGNERS_FOUND,
    INVALID_CRYPTOGRAPHIC_SIGNATURE,
    MISSING_SIGNING_TIME,
    CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING,
    CRL_ISSUER_MISMATCH,
    CRL_EXPIRED_AT_SIGNING_TIME,
    CERTIFICATE_REVOKED_BEFORE_SIGNING,
    CERTIFICATE_CHAIN_INVALID
}
