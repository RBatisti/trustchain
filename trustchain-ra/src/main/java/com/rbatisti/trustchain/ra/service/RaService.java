package com.rbatisti.trustchain.ra.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.hash.HashService;
import com.rbatisti.trustchain.ra.client.IntermediaryClient;
import com.rbatisti.trustchain.ra.client.RepositoryClient;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.PublicKey;

@Service
public class RaService {

    private static final Logger log = LoggerFactory.getLogger(RaService.class);

    private final CsrService csrService;
    private final RepositoryClient repositoryClient;
    private final IntermediaryClient intermediaryClient;

    public RaService(CsrService csrService,
                     RepositoryClient repositoryClient,
                     IntermediaryClient intermediaryClient) {
        this.csrService = csrService;
        this.repositoryClient = repositoryClient;
        this.intermediaryClient = intermediaryClient;
    }

    /**
     * Processes a certificate signing request:
     * 1. Validates the CSR signature.
     * 2. Checks for an existing active certificate with the same subject.
     * 3. Forwards the CSR to the Intermediary CA for signing.
     *
     * @param csrPem PEM-encoded PKCS#10 CSR submitted by the end user.
     * @return PEM-encoded signed X.509 certificate.
     * @throws IllegalArgumentException if the CSR signature is invalid or subject already has an active certificate.
     * @throws RuntimeException if signing fails.
     */
    public String processSigningRequest(String csrPem) throws Exception {
        PKCS10CertificationRequest csr = csrService.parsePem(csrPem);

        if (!csrService.verifySignature(csr)) {
            log.warn("Rejected CSR with invalid signature. Subject: {}", csr.getSubject());
            throw new IllegalArgumentException("CSR signature is invalid");
        }

        String subjectDn = csr.getSubject().toString();

        if (repositoryClient.hasActiveCertificate(subjectDn)) {
            log.warn("Rejected CSR: active certificate already exists for subject: {}", subjectDn);
            throw new IllegalStateException("An active certificate already exists for subject: " + subjectDn);
        }

        PublicKey publicKey = csrService.getPublicKey(csr);
        String publicKeyHash = new HashService(Constants.HASH_ALGORITHM).hexHash(publicKey.getEncoded());

        if (repositoryClient.hasPublicKey(publicKeyHash)) {
            log.warn("Rejected CSR: public key already in use. Subject: {}", subjectDn);
            throw new IllegalStateException("The provided public key is already associated with an existing certificate");
        }

        log.info("CSR validated. Forwarding to Intermediary CA for subject: {}", subjectDn);
        return intermediaryClient.signCsr(csrPem);
    }
}
