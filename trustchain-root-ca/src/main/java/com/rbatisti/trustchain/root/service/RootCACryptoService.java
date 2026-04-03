package com.rbatisti.trustchain.root.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.certificate.CertificateUtils;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.keystore.KeyStoreFactory;
import com.rbatisti.trustchain.keystore.KeyStoreService;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * Core cryptographic operations for the Root CA.
 *
 * Responsibilities:
 *   1. Generate the EC key pair and self-signed Root CA certificate
 *   2. Persist the certificate (PEM) and key material (PKCS#12 keystore) to disk
 *   3. Sign PKCS#10 CSRs received from Intermediary CAs
 */
@Service
public class RootCACryptoService {

    private static final Logger log = LoggerFactory.getLogger(RootCACryptoService.class);

    private final CertificateService certificateService;

    @Value("${root-ca.validity-days}")
    private int validityDays;

    @Value("${root-ca.intermediary-validity-days}")
    private int intermediaryValidityDays;

    @Value("${root-ca.keys-output-dir}")
    private String keysOutputDir;

    @Value("${root-ca.keystore-password}")
    private String keystorePassword;

    private KeyPair rootKeyPair;
    private X509Certificate rootCertificate;

    public RootCACryptoService(CertificateService certificateService) {
        this.certificateService = certificateService;
    }

    /**
     * Bundles the signed certificate together with its PEM representation so that
     * the orchestrator can publish to the repository and deliver to the Intermediary
     * CA from a single call to {@link #signCsr(String)}, without relying on mutable state.
     */
    public record SignedCert(X509Certificate certificate, String pem) {}

    /**
     * Initializes the Root CA.
     * <p>
     * If key material already exists on disk (from a previous run), it is loaded and
     * reused — no new keys or certificates are generated. Returns {@code false} in that
     * case so the orchestrator knows a full PKI bootstrap is not needed.
     *
     * @return {@code true} if new key material was generated (first run),
     *         {@code false} if existing material was reloaded from disk (restart).
     */
    public boolean initialize() throws Exception {
        Path dir = Path.of(keysOutputDir);
        Path certPath = dir.resolve("root-cert.pem");
        Path keystorePath = dir.resolve("root-keystore.p12");

        if (Files.exists(certPath) && Files.exists(keystorePath)) {
            log.info("Existing Root CA key material found — reusing from disk.");
            rootCertificate = CertificateIOService.readCertificate(certPath.toString());
            rootKeyPair = loadKeyPairFromKeystore(keystorePath);
            log.info("Root CA loaded. Certificate serial: {}", rootCertificate.getSerialNumber());
            return false;
        }

        log.info("Generating Root CA key pair ({} bits)...", Constants.ROOT_KEY_SIZE);
        rootKeyPair = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);

        log.info("Issuing self-signed Root CA certificate...");
        rootCertificate = certificateService.generateCertificate(
                CertificateProfile.ROOT_CA,
                rootKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                Constants.ROOT_NAME,
                Constants.ROOT_NAME,
                validityDays
        );

        Files.createDirectories(dir);
        CertificateIOService.saveCertificate(rootCertificate, certPath.toString());
        log.info("Root CA certificate saved to: {}", certPath.toAbsolutePath());
        persistKeyStore(dir, rootKeyPair.getPrivate(), rootCertificate, Constants.ROOT_ALIAS, "root-keystore.p12");
        log.info("Root CA initialized. Certificate serial: {}", rootCertificate.getSerialNumber());
        return true;
    }

    /**
     * Parses a PKCS#10 CSR, issues an Intermediary CA certificate signed by the Root CA,
     * and returns the result as a {@link SignedCert} record.
     *
     * @param csrPem PEM-encoded PKCS#10 Certificate Signing Request.
     * @return The signed certificate paired with its PEM representation.
     */
    public SignedCert signCsr(String csrPem) throws Exception {
        if (rootKeyPair == null || rootCertificate == null) {
            throw new IllegalStateException("Root CA not initialized — call initialize() first.");
        }

        log.info("Parsing CSR from Intermediary CA...");
        CsrService csrService = new CsrService();
        PKCS10CertificationRequest csr = csrService.parsePem(csrPem);

        PublicKey subjectPublicKey = csrService.getPublicKey(csr);

        log.info("Signing Intermediary CA certificate...");
        X509Certificate intermediaryCert = certificateService.generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                subjectPublicKey,
                rootKeyPair.getPrivate(),
                csr.getSubject().toString(),
                rootCertificate.getSubjectX500Principal().getName(),
                intermediaryValidityDays
        );

        log.info("Intermediary CA certificate signed. Serial: {}", intermediaryCert.getSerialNumber());
        return new SignedCert(intermediaryCert, CertificateUtils.toPem(intermediaryCert));
    }

    public X509Certificate getRootCertificate() {
        return rootCertificate;
    }

    public String getRootCertificatePem() {
        return CertificateUtils.toPem(rootCertificate);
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

    private void persistKeyStore(Path dir, PrivateKey privateKey, X509Certificate cert,
                                  String alias, String filename) {
        char[] password = keystorePassword.toCharArray();

        try {
            String path = dir.resolve(filename).toString();
            KeyStoreFactory.generatePkcs12(privateKey, cert, path, alias, password);
            log.info("KeyStore saved to: {}", path);
        } catch (Exception e) {
            log.error("Failed to save KeyStore '{}': {}", filename, e.getMessage(), e);
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
