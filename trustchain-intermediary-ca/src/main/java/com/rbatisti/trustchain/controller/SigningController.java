package com.rbatisti.trustchain.controller;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.client.CertificatePublisherClient;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.service.CryptoService;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.PublicKey;
import java.security.cert.X509Certificate;

import static com.rbatisti.trustchain.certificate.CertificateUtils.toPem;

@RestController
@RequestMapping("/sign")
public class SigningController {

    private static final Logger log = LoggerFactory.getLogger(SigningController.class);

    private final CryptoService cryptoService;
    private final CsrService csrService;
    private final CertificateService certificateService;
    private final CertificatePublisherClient repositoryClient;

    public SigningController(
            CryptoService cryptoService,
            CsrService csrService,
            CertificateService certificateService,
            CertificatePublisherClient repositoryClient
    ) {
        this.cryptoService = cryptoService;
        this.csrService = csrService;
        this.certificateService = certificateService;
        this.repositoryClient = repositoryClient;
    }

    @PostMapping(consumes = MediaType.TEXT_PLAIN_VALUE, produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> signCsr(@RequestBody String csrPem) {
        if (cryptoService.getCertificate() == null || cryptoService.getKeyPair() == null) {
            log.warn("Sign request received but Intermediary CA is not yet bootstrapped.");
            return ResponseEntity.status(503).body("Intermediary CA not yet bootstrapped");
        }

        try {
            PKCS10CertificationRequest csr = csrService.parsePem(csrPem);

            if (!csrService.verifySignature(csr)) {
                log.warn("Rejected CSR with invalid signature. Subject: {}", csr.getSubject());
                return ResponseEntity.badRequest().body("Invalid CSR signature");
            }

            String subjectDn = csr.getSubject().toString();
            PublicKey subjectPublicKey = csrService.getPublicKey(csr);
            X509Certificate caCert = cryptoService.getCertificate();
            String issuerDn = caCert.getSubjectX500Principal().getName();

            X509Certificate issued = certificateService.generateCertificate(
                    CertificateProfile.END_ENTITY,
                    subjectPublicKey,
                    cryptoService.getKeyPair().getPrivate(),
                    subjectDn,
                    issuerDn,
                    Constants.CERTIFICATE_VALIDITY
            );

            String certPem = toPem(issued);
            repositoryClient.publishCertificate(issued, certPem);
            log.info("Signed and published certificate for subject: {}", subjectDn);

            return ResponseEntity.ok(certPem);

        } catch (Exception e) {
            log.error("Failed to sign CSR: {}", e.getMessage(), e);
            return ResponseEntity.internalServerError().body("Failed to sign CSR: " + e.getMessage());
        }
    }
}
