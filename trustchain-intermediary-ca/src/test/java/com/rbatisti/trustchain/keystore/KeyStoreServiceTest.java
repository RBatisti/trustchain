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
import java.io.FileOutputStream;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class KeyStoreServiceTest {

    @TempDir
    Path tempDir;

    private KeyPair keyPair;
    private X509Certificate certificate;
    private Path keystorePath;
    private final char[] password = "test-password".toCharArray();
    private final String alias = "test-alias";

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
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

        keystorePath = tempDir.resolve("keystore.p12");
        KeyStoreFactory.generatePkcs12(
                keyPair.getPrivate(),
                certificate,
                keystorePath.toString(),
                alias,
                password
        );
    }

    @Test
    public void testOpenAndRetrieveData() throws Exception {
        KeyStoreService keyStoreService = new KeyStoreService(password);
        keyStoreService.open(keystorePath.toString());

        PrivateKey retrievedKey = keyStoreService.getKey();
        X509Certificate retrievedCert = keyStoreService.getCertificate();

        // Verify that the extracted key and certificate match the original ones
        assertThat(retrievedKey).isNotNull();
        assertThat(retrievedKey.getEncoded()).isEqualTo(keyPair.getPrivate().getEncoded());

        assertThat(retrievedCert).isNotNull();
        assertThat(retrievedCert.getEncoded()).isEqualTo(certificate.getEncoded());
    }

    @Test
    public void testOpenWithWrongPasswordThrowsException() throws Exception {
        char[] wrongPassword = "wrong-password".toCharArray();
        KeyStoreService service = new KeyStoreService(wrongPassword);

        // Attempting to open the keystore with an invalid password should fail
        assertThatThrownBy(() -> service.open(keystorePath.toString()))
                .isInstanceOf(java.io.IOException.class)
                .hasMessageContaining("keystore password was incorrect");
    }

    @Test
    public void testClearPasswordPreventsSubsequentKeyRetrieval() throws Exception {
        KeyStoreService keyStoreService = new KeyStoreService(password);
        keyStoreService.open(keystorePath.toString());

        keyStoreService.clearPassword();

        // Attempting to extract the private key without the password should throw an exception
        assertThatThrownBy(keyStoreService::getKey)
                .isInstanceOf(UnrecoverableKeyException.class);
    }

    @Test
    public void testOpenWithInvalidPathThrowsException() throws Exception {
        KeyStoreService keyStoreService = new KeyStoreService(password);
        Path invalidKeystorePath = Path.of("unexists_keystore.p12");

        assertThat(invalidKeystorePath).doesNotExist();
        assertThatThrownBy(() -> keyStoreService.open(invalidKeystorePath.toString()))
                .isInstanceOf(java.io.IOException.class);
    }

    @Test
    public void testOpenKeystoreWithMultipleAliasesThrowsException() throws Exception {
        // Manually inject a second key entry to simulate duplicates
        KeyStore keyStore = KeyStore.getInstance(Constants.REPOSITORY_FORMAT);
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            keyStore.load(fis, password);
        }

        KeyPair secondKeyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        X509Certificate secondCert = new CertificateService().generateCertificate(
                CertificateProfile.END_ENTITY,
                secondKeyPair.getPublic(),
                secondKeyPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                "CN=Second User",
                "CN=Second User",
                Constants.CERTIFICATE_VALIDITY
        );

        keyStore.setKeyEntry("second-alias", secondKeyPair.getPrivate(), password, new X509Certificate[]{secondCert});

        try (FileOutputStream fos = new FileOutputStream(keystorePath.toFile())) {
            keyStore.store(fos, password);
        }

        KeyStoreService service = new KeyStoreService(password);

        assertThatThrownBy(() -> service.open(keystorePath.toString()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate alias found in the repository");
    }

    @Test
    public void testRetrieveKeyWithoutOpeningThrowsException() throws Exception {
        KeyStoreService keyStoreService = new KeyStoreService(password);

        // Attempting to get the key before calling open() should fail gracefully
        assertThatThrownBy(keyStoreService::getKey)
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("KeyStore has not been opened");
    }
}
