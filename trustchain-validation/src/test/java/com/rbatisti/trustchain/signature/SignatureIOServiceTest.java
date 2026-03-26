package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.core.CryptoUtils;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class SignatureIOServiceTest {

    @TempDir
    Path tempDir;

    private CMSSignedData signedData;

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
        KeyPair keyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);

        CertificateService certificateService = new CertificateService();
        X509Certificate certificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                keyPair.getPublic(),
                keyPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.USER_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        Path dataToSignPath = tempDir.resolve("data_to_sign.txt");
        CryptoUtils.saveFile("Test content for signature".getBytes(), dataToSignPath.toString());

        SignatureService signatureService = new SignatureService(certificate, keyPair.getPrivate());
        signedData = signatureService.sign(dataToSignPath.toString(), true);
    }

    @Test
    public void testSaveAndReadSignaturePreservesData() throws Exception {
        Path signaturePath = tempDir.resolve("signature.der");

        SignatureIOService.saveSignature(signedData, signaturePath.toString());

        assertThat(signaturePath).exists().isNotEmptyFile();

        CMSSignedData loadedSignature = SignatureIOService.readSignature(signaturePath.toString());

        assertThat(loadedSignature).isNotNull();
        assertThat(loadedSignature.getEncoded()).isEqualTo(signedData.getEncoded());
    }

    @Test
    public void testReadInvalidSignatureThrowsCMSException() throws Exception {
        Path invalidPath = tempDir.resolve("corrupted_signature.der");
        CryptoUtils.saveFile("invalid cms data".getBytes(), invalidPath.toString());

        assertThatThrownBy(() -> SignatureIOService.readSignature(invalidPath.toString()))
                .isInstanceOf(CMSException.class);
    }

    @Test
    public void testReadNonExistentSignatureThrowsIOException() {
        Path nonExistentPath = tempDir.resolve("non_existent.der");

        assertThatThrownBy(() -> SignatureIOService.readSignature(nonExistentPath.toString()))
                .isInstanceOf(IOException.class);
    }
}
