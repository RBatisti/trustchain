package com.rbatisti.trustchain.keystore;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.FileInputStream;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class KeyStoreFactoryTest {

    @TempDir
    Path tempDir;

    private KeyPair keyPair;
    private X509Certificate certificate;
    private final String alias = "test-alias";
    private final char[] password = "test-password".toCharArray();

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() {
        // Generate a key pair and a self-signed certificate to store in the PKCS12 file
        keyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);

        CertificateService certificateService = new CertificateService();
        certificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                keyPair.getPublic(),
                keyPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.USER_NAME,
                Constants.CERTIFICATE_VALIDITY
        );
    }

    @Test
    public void testGeneratePkcs12CreatesFile() throws Exception {
        Path keystorePath = tempDir.resolve("test.p12");
        KeyStoreFactory.generatePkcs12(
                keyPair.getPrivate(),
                certificate,
                keystorePath.toString(),
                alias,
                password
        );

        // Verify that the file was created
        assertThat(keystorePath).exists().isNotEmptyFile();
    }

    @Test
    public void testGeneratedPkcs12ContainsCorrectData() throws Exception {
        Path keystorePath = tempDir.resolve("verify.p12");

        KeyStoreFactory.generatePkcs12(
                keyPair.getPrivate(),
                certificate,
                keystorePath.toString(),
                alias,
                password
        );

        // Manually load the generated keystore
        KeyStore keyStore = KeyStore.getInstance(Constants.REPOSITORY_FORMAT);
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            keyStore.load(fis, password);
        }

        // Verify the alias exists and the key entry
        assertThat(keyStore.containsAlias(alias)).isTrue();
        assertThat(keyStore.isKeyEntry(alias)).isTrue();

        assertThat(keyStore.containsAlias("wrong-alias")).isFalse();

        // Verify the stored private key matches the original one
        PrivateKey recoveredKey = (PrivateKey) keyStore.getKey(alias, password);
        assertThat(recoveredKey.getEncoded()).isEqualTo(keyPair.getPrivate().getEncoded());

        // Check the stored certificate matches the original one
        X509Certificate recoveredCertificate = (X509Certificate) keyStore.getCertificate(alias);
        assertThat(recoveredCertificate.getEncoded()).isEqualTo(certificate.getEncoded());
    }

    @Test
    public void testGeneratePkcs12ThrowsExceptionOnInvalidPath() {
        String invalidPath = tempDir.toString();

        assertThatThrownBy(() -> KeyStoreFactory.generatePkcs12(
                keyPair.getPrivate(),
                certificate,
                invalidPath,
                alias,
                password
        )).isInstanceOf(java.io.IOException.class);
    }
}
