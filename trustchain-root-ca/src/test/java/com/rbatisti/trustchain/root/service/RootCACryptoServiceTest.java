package com.rbatisti.trustchain.root.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RootCACryptoServiceTest {

    @TempDir
    Path tempDir;

    private RootCACryptoService service;

    @BeforeAll
    static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    void setUp() {
        service = new RootCACryptoService(new CertificateService());
        ReflectionTestUtils.setField(service, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(service, "keystorePassword", "test-password");
        ReflectionTestUtils.setField(service, "validityDays", 3650);
        ReflectionTestUtils.setField(service, "intermediaryValidityDays", 1825);
    }

    @Test
    void initialize_freshStart_returnsTrue() throws Exception {
        boolean fresh = service.initialize();

        assertThat(fresh).isTrue();
    }

    @Test
    void initialize_freshStart_generatesValidSelfSignedCertificate() throws Exception {
        service.initialize();

        X509Certificate cert = service.getRootCertificate();
        assertThat(cert).isNotNull();
        assertThat(cert.getSubjectX500Principal().getName()).isEqualTo(Constants.ROOT_NAME);
        assertThat(cert.getIssuerX500Principal().getName()).isEqualTo(Constants.ROOT_NAME);

        // must be self-signed
        cert.verify(cert.getPublicKey());
    }

    @Test
    void initialize_freshStart_persistsPemAndKeystore() throws Exception {
        service.initialize();

        assertThat(tempDir.resolve("root-cert.pem")).exists();
        assertThat(tempDir.resolve("root-keystore.p12")).exists();
    }

    @Test
    void initialize_whenFilesAlreadyExist_returnsFalse() throws Exception {
        service.initialize(); // first run — creates files

        RootCACryptoService reloaded = new RootCACryptoService(new CertificateService());
        ReflectionTestUtils.setField(reloaded, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(reloaded, "keystorePassword", "test-password");
        ReflectionTestUtils.setField(reloaded, "validityDays", 3650);
        ReflectionTestUtils.setField(reloaded, "intermediaryValidityDays", 1825);

        boolean fresh = reloaded.initialize();

        assertThat(fresh).isFalse();
    }

    @Test
    void initialize_whenFilesAlreadyExist_loadsIdenticalCertificate() throws Exception {
        service.initialize();
        X509Certificate original = service.getRootCertificate();

        RootCACryptoService reloaded = new RootCACryptoService(new CertificateService());
        ReflectionTestUtils.setField(reloaded, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(reloaded, "keystorePassword", "test-password");
        ReflectionTestUtils.setField(reloaded, "validityDays", 3650);
        ReflectionTestUtils.setField(reloaded, "intermediaryValidityDays", 1825);
        reloaded.initialize();

        assertThat(reloaded.getRootCertificate().getEncoded())
                .isEqualTo(original.getEncoded());
    }

    @Test
    void initialize_whenFilesAlreadyExist_loadsPrivateKeyCapableOfSigning() throws Exception {
        service.initialize();

        RootCACryptoService reloaded = new RootCACryptoService(new CertificateService());
        ReflectionTestUtils.setField(reloaded, "keysOutputDir", tempDir.toString());
        ReflectionTestUtils.setField(reloaded, "keystorePassword", "test-password");
        ReflectionTestUtils.setField(reloaded, "validityDays", 3650);
        ReflectionTestUtils.setField(reloaded, "intermediaryValidityDays", 1825);
        reloaded.initialize();

        // generate a CSR and sign it with the reloaded key — proves the private key loaded correctly
        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();
        String csrPem = csrService.convertToPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, intermediaryKeys));

        RootCACryptoService.SignedCert signed = reloaded.signCsr(csrPem);
        signed.certificate().verify(reloaded.getRootCertificate().getPublicKey());
    }

    @Test
    void signCsr_returnsIntermediaryCAProfile() throws Exception {
        service.initialize();

        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();
        String csrPem = csrService.convertToPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, intermediaryKeys));

        RootCACryptoService.SignedCert signed = service.signCsr(csrPem);

        X509Certificate cert = signed.certificate();
        assertThat(cert).isNotNull();
        assertThat(cert.getSubjectX500Principal().getName()).isEqualTo(Constants.INTERMEDIARY_NAME);
        assertThat(cert.getIssuerX500Principal().getName()).isEqualTo(Constants.ROOT_NAME);
        // must be signed by root key
        cert.verify(service.getRootCertificate().getPublicKey());
    }

    @Test
    void signCsr_returnedPemMatchesCertificate() throws Exception {
        service.initialize();

        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();
        String csrPem = csrService.convertToPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, intermediaryKeys));

        RootCACryptoService.SignedCert signed = service.signCsr(csrPem);

        assertThat(signed.pem()).isNotBlank().contains("BEGIN CERTIFICATE");
    }

    @Test
    void signCsr_beforeInitialize_throwsIllegalStateException() {
        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();

        assertThatThrownBy(() -> {
            String csrPem = csrService.convertToPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, intermediaryKeys));
            service.signCsr(csrPem);
        }).isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("initialize()");
    }

    @Test
    void getRootCertificatePem_containsPemHeader() throws Exception {
        service.initialize();

        String pem = service.getRootCertificatePem();

        assertThat(pem).contains("BEGIN CERTIFICATE").contains("END CERTIFICATE");
    }

    @Test
    void signCsr_certificateHasIntermediaryCAProfile() throws Exception {
        service.initialize();

        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CsrService csrService = new CsrService();
        String csrPem = csrService.convertToPem(csrService.createCsr(Constants.INTERMEDIARY_NAME, intermediaryKeys));

        RootCACryptoService.SignedCert signed = service.signCsr(csrPem);

        // INTERMEDIARY_CA profile must set BasicConstraints (cA=true)
        assertThat(signed.certificate().getBasicConstraints()).isGreaterThanOrEqualTo(0);
    }
}
