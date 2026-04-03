package com.rbatisti.trustchain.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.keystore.KeyStoreService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;

/**
 * Generates the Intermediary CA key pair and CSR on startup.
 * The private key is persisted to disk.
 * The CSR is exposed via REST for the Root CA to sign.
 */
@Service
public class CryptoService {

    private static final Logger log = LoggerFactory.getLogger(CryptoService.class);

    @Value("${intermediary-ca.keys-output-dir}")
    private String keysOutputDir;

    @Value("${intermediary-ca.keystore-password}")
    private String keystorePassword;

    private String csrPem;
    private KeyPair keyPair;
    private X509Certificate certificate;

    @PostConstruct
    public void initialize() throws Exception {
        Path dir = Path.of(keysOutputDir);
        Path certPath = dir.resolve("intermediary-cert.pem");
        Path keystorePath = dir.resolve("intermediary-keystore.p12");

        if (Files.exists(certPath) && Files.exists(keystorePath)) {
            log.info("Existing Intermediary CA key material found — reusing from disk.");
            this.keyPair = loadKeyPairFromKeystore(keystorePath);
            this.certificate = CertificateIOService.readCertificate(certPath.toString());
            log.info("Intermediary CA loaded. Certificate serial: {}", certificate.getSerialNumber());
            return;
        }

        log.info("Generating Intermediary CA key pair ({} bits)...", Constants.INTERMEDIARY_KEY_SIZE);
        this.keyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();
        csrPem = csrService.toPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, this.keyPair));
        log.info("CSR generated. Waiting for Root CA to sign it.");
        log.info("CSR available at GET http://localhost:8081/csr");
    }

    public boolean isBootstrapped() {
        return certificate != null;
    }

    private KeyPair loadKeyPairFromKeystore(Path path) throws Exception {
        KeyStoreService ks = new KeyStoreService(keystorePassword.toCharArray());
        try {
            ks.open(path.toString());
            return new KeyPair(ks.getCertificate().getPublicKey(), ks.getKey());
        } finally {
            ks.clearPassword();
        }
    }

    public String getCsrPem() {
        return csrPem;
    }

    public KeyPair getKeyPair() {
        return keyPair;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    public void storeCertificate(X509Certificate certificate) {
        this.certificate = certificate;
    }
}
