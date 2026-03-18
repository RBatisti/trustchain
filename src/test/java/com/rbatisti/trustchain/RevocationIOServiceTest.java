package com.rbatisti.trustchain;

import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.core.CryptoUtils;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.revocation.RevocationIOService;
import com.rbatisti.trustchain.revocation.RevocationService;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CRLException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class RevocationIOServiceTest {

    @TempDir
    Path tempDir;

    private KeyPair caKeyPair;
    private X509CRL crl;

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
        // Set up a CA to sign the test CRL
        caKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        X509Certificate caCertificate = new CertificateService().generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                caKeyPair.getPublic(),
                caKeyPair.getPrivate(),
                Constants.INTERMEDIARY_SERIAL_NUMBER,
                Constants.INTERMEDIARY_NAME,
                Constants.INTERMEDIARY_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // Create a CRL with sample revoked serials
        RevocationService service = new RevocationService(caKeyPair.getPrivate(), caCertificate);
        service.addRevocationSerials(Set.of(BigInteger.valueOf(42), BigInteger.valueOf(99)));
        crl = service.generateCRL();
    }

    @Test
    void testSaveAndReadCRLPreservesData() throws Exception {
        Path path = tempDir.resolve("crl.pem");
        RevocationIOService.saveCRL(crl, path.toString());

        X509CRL loaded = RevocationIOService.readCRL(path.toString());

        // Verify that all core CRL data was preserved during IO
        assertThat(loaded.getIssuerX500Principal()).isEqualTo(crl.getIssuerX500Principal());
        assertThat(loaded.getThisUpdate()).isEqualTo(crl.getThisUpdate());
        assertThat(loaded.getNextUpdate()).isEqualTo(crl.getNextUpdate());
        assertThat(loaded.getRevokedCertificate(BigInteger.valueOf(42))).isNotNull();
        assertThat(loaded.getRevokedCertificate(BigInteger.valueOf(99))).isNotNull();
        assertThat(loaded.getRevokedCertificates()).hasSameSizeAs(crl.getRevokedCertificates());
    }

    @Test
    void testCRLSignatureVerificationDoesNotThrow() throws Exception {
        Path path = tempDir.resolve("crl.pem");
        RevocationIOService.saveCRL(crl, path.toString());

        X509CRL loaded = RevocationIOService.readCRL(path.toString());

        // Signature must be valid when verified with the correct CA public key
        loaded.verify(caKeyPair.getPublic());
    }

    @Test
    void testCRLSignatureVerificationWithWrongKey() throws Exception {
        Path path = tempDir.resolve("crl.pem");
        RevocationIOService.saveCRL(crl, path.toString());

        X509CRL loaded = RevocationIOService.readCRL(path.toString());
        KeyPair wrongKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);

        // Verification must throw an exception if the key does not match the signer
        assertThatThrownBy(() -> loaded.verify(wrongKeyPair.getPublic()))
                .isInstanceOf(SignatureException.class);
    }

    @Test
    void testReadCorruptedCRLThrowsException() throws Exception {
        String CRL_DESCRIPTION = "X509 CRL";

        Path corrupted = tempDir.resolve("corrupted.pem");
        CryptoUtils.saveFile(CRL_DESCRIPTION, "this is not a valid CRL".getBytes(), corrupted.toString());

        assertThatThrownBy(() -> RevocationIOService.readCRL(corrupted.toString()))
                .isInstanceOf(CRLException.class);
    }

    @Test
    void testReadNonExistentCRLThrowsIOException() {
        String nonExistent = tempDir.resolve("non_existent.pem").toString();

        assertThatThrownBy(() -> RevocationIOService.readCRL(nonExistent))
                .isInstanceOf(java.io.IOException.class);
    }

    @Test
    void testSaveCRLCreatesFile() throws Exception {
        Path path = tempDir.resolve("output.pem");

        RevocationIOService.saveCRL(crl, path.toString());

        assertThat(path).exists().isNotEmptyFile();
    }
}
