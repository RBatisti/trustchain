package com.rbatisti.trustchain.controller;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateUtils;
import com.rbatisti.trustchain.keystore.KeyStoreFactory;
import com.rbatisti.trustchain.service.CryptoService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * Exposes the CSR and accepts the signed certificate from the Root CA.
 */
@RestController
public class CsrController {

    private static final Logger log = LoggerFactory.getLogger(CsrController.class);

    private final CryptoService cryptoService;

    @Value("${intermediary-ca.keys-output-dir}")
    private String keysOutputDir;

    @Value("${intermediary-ca.keystore-password}")
    private String keystorePassword;

    public CsrController(CryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    /**
     * Root CA calls this to retrieve the CSR and sign it.
     */
    @GetMapping(value = "/csr", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getCsr() {
        return ResponseEntity.ok(cryptoService.getCsrPem());
    }

    /**
     * Root CA calls this to deliver the signed certificate back.
     * The certificate is persisted to disk alongside the private key.
     */
    @PostMapping(value = "/certificate", consumes = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> receiveCertificate(@RequestBody String certificatePem) {
        try {
            Path dir = Path.of(keysOutputDir);
            Files.createDirectories(dir);

            // Persist PEM file
            Path certPath = dir.resolve("intermediary-cert.pem");
            Files.writeString(certPath, certificatePem);
            log.info("Certificate PEM saved to: {}", certPath.toAbsolutePath());

            X509Certificate cert = CertificateUtils.parsePem(certificatePem);

            // Store certificate in memory for signing operations
            cryptoService.storeCertificate(cert);

            // Save PKCS12 keystore with the private key and the signed certificate.
            String keystorePath = dir.resolve("intermediary-keystore.p12").toString();
            char[] password = keystorePassword.toCharArray();
            try {
                KeyStoreFactory.generatePkcs12(
                        cryptoService.getKeyPair().getPrivate(),
                        cert,
                        keystorePath,
                        Constants.INTERMEDIARY_ALIAS,
                        password
                );
                log.info("KeyStore saved to: {}", keystorePath);
            } catch (Exception e) {
                log.error("Failed to save KeyStore — cert PEM is available but key material is unprotected: {}", e.getMessage(), e);
            } finally {
                Arrays.fill(password, '\0');
            }

            return ResponseEntity.ok("Certificate saved to: " + certPath.toAbsolutePath());
        } catch (Exception e) {
            log.error("Failed to process received certificate: {}", e.getMessage(), e);
            return ResponseEntity.internalServerError().body("Failed to save certificate: " + e.getMessage());
        }
    }

    /**
     * Health check endpoint.
     */
    @GetMapping("/health")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("UP");
    }
}
