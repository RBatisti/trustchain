package com.rbatisti.trustchain.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateIOService;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.keystore.KeyStoreFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoServiceTest {

    @TempDir
    Path tempDir;

    private CryptoService cryptoService;

    @BeforeAll
    static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    void setUp() {
        cryptoService = new CryptoService();
        ReflectionTestUtils.setField(cryptoService, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(cryptoService, "keystorePassword", "test-password");
    }

    @Test
    void initialize_freshStart_generatesKeyPair() throws Exception {
        cryptoService.initialize();

        assertThat(cryptoService.getKeyPair()).isNotNull();
        assertThat(cryptoService.getKeyPair().getPrivate()).isNotNull();
        assertThat(cryptoService.getKeyPair().getPublic()).isNotNull();
    }

    @Test
    void initialize_freshStart_generatesCsrPem() throws Exception {
        cryptoService.initialize();

        assertThat(cryptoService.getCsrPem())
                .isNotBlank()
                .contains("BEGIN CERTIFICATE REQUEST");
    }

    @Test
    void initialize_freshStart_isNotBootstrapped() throws Exception {
        cryptoService.initialize();

        assertThat(cryptoService.isBootstrapped()).isFalse();
    }

    @Test
    void initialize_freshStart_doesNotPersistFiles() throws Exception {
        cryptoService.initialize();

        assertThat(tempDir.resolve("intermediary-cert.pem")).doesNotExist();
        assertThat(tempDir.resolve("intermediary-keystore.p12")).doesNotExist();
    }

    @Test
    void storeCertificate_setsBootstrapped() throws Exception {
        cryptoService.initialize();
        X509Certificate cert = buildDummyCert(cryptoService.getKeyPair());

        cryptoService.storeCertificate(cert);

        assertThat(cryptoService.isBootstrapped()).isTrue();
        assertThat(cryptoService.getCertificate()).isEqualTo(cert);
    }

    @Test
    void initialize_whenFilesExist_loadsFromDiskWithoutGeneratingCsr() throws Exception {
        cryptoService.initialize();
        KeyPair firstKeyPair = cryptoService.getKeyPair();
        X509Certificate cert = buildDummyCert(firstKeyPair);
        persistToDisk(firstKeyPair, cert);

        CryptoService reloaded = new CryptoService();
        ReflectionTestUtils.setField(reloaded, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(reloaded, "keystorePassword", "test-password");
        reloaded.initialize();

        assertThat(reloaded.getCsrPem()).isNull();
        assertThat(reloaded.getKeyPair().getPrivate().getEncoded())
                .isEqualTo(firstKeyPair.getPrivate().getEncoded());
    }

    @Test
    void initialize_whenFilesExist_isBootstrapped() throws Exception {
        cryptoService.initialize();
        KeyPair keyPair = cryptoService.getKeyPair();
        X509Certificate cert = buildDummyCert(keyPair);
        persistToDisk(keyPair, cert);

        CryptoService reloaded = new CryptoService();
        ReflectionTestUtils.setField(reloaded, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(reloaded, "keystorePassword", "test-password");
        reloaded.initialize();

        assertThat(reloaded.isBootstrapped()).isTrue();
    }


    private X509Certificate buildDummyCert(KeyPair keyPair) {
        return new CertificateService().generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                keyPair.getPublic(),
                keyPair.getPrivate(),
                Constants.INTERMEDIARY_SERIAL_NUMBER,
                Constants.INTERMEDIARY_NAME,
                Constants.INTERMEDIARY_NAME,
                365
        );
    }

    private void persistToDisk(KeyPair keyPair, X509Certificate cert) throws Exception {
        CertificateIOService.saveCertificate(
                cert, tempDir.resolve("intermediary-cert.pem").toString());

        KeyStoreFactory.generatePkcs12(
                keyPair.getPrivate(), cert,
                tempDir.resolve("intermediary-keystore.p12").toString(),
                Constants.INTERMEDIARY_ALIAS,
                "test-password".toCharArray());
    }
}
