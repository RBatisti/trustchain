package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.utils.Utils;
import org.bouncycastle.cms.CMSProcessable;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class SignatureServiceTest {

    @TempDir
    Path tempDir;

    private KeyPair keyPair;
    private X509Certificate certificate;
    private Path dataToSignPath;
    private SignatureService signatureService;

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

        signatureService = new SignatureService(certificate, keyPair.getPrivate());

        dataToSignPath = tempDir.resolve("data_to_sign.txt");
        Utils.saveFile( "Test content for signature".getBytes(), dataToSignPath.toString());
    }

    @Test
    public void testSignEncapsulatedContentIsPreserved() throws Exception {
        byte[] originalContent = Utils.readFile(dataToSignPath.toString());

        CMSSignedData signedData = signatureService.sign(dataToSignPath.toString(), true);

        CMSProcessable signedContent = signedData.getSignedContent();
        byte[] extractedContent = (byte[]) signedContent.getContent();

        assertThat(extractedContent).isEqualTo(originalContent);
    }

    @Test
    public void testSignEncapsulatedIsValid() throws Exception {
        CMSSignedData signedData = signatureService.sign(dataToSignPath.toString(), true);

        SignerInformationStore signers = signedData.getSignerInfos();
        SignerInformation signer = signers.getSigners().iterator().next();

        JcaSimpleSignerInfoVerifierBuilder builder =
                new JcaSimpleSignerInfoVerifierBuilder();

        boolean valid = signer.verify(builder.build(certificate));

        assertThat(valid).isTrue();
    }

    @Test
    public void testSignatureIsRejectedWithWrongKey() throws Exception {
        KeyPair otherPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);

        CertificateService certificateService = new CertificateService();
        X509Certificate otherCertificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                otherPair.getPublic(),
                otherPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.USER_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        CMSSignedData signedData = signatureService.sign(dataToSignPath.toString(), true);

        SignerInformation signer = signedData.getSignerInfos().getSigners().iterator().next();
        JcaSimpleSignerInfoVerifierBuilder builder =
                new JcaSimpleSignerInfoVerifierBuilder();

        boolean valid = signer.verify(builder.build(otherCertificate));

        assertThat(valid).isFalse();
    }

    @Test
    public void testSignEncapsulatedSuccess() throws Exception {
        CMSSignedData signedData = signatureService.sign(dataToSignPath.toString(), true);

        assertThat(signedData).isNotNull();
        assertThat(signedData.getSignerInfos().getSigners()).hasSize(1);

        assertThat(signedData.getSignedContent()).isNotNull();
    }

    @Test
    public void testSignDetachedSuccess() throws Exception {
        CMSSignedData signedData = signatureService.sign(dataToSignPath.toString(), false);

        assertThat(signedData).isNotNull();
        assertThat(signedData.getSignerInfos().getSigners()).hasSize(1);

        byte[] encodedSignature = signedData.getEncoded();
        CMSSignedData parseSignedData = new CMSSignedData(encodedSignature);

        assertThat(parseSignedData.getSignedContent()).isNull();
    }

    @Test
    public void testSignThrowsIoExceptionForInvalidPath() {
        String invalidPath = tempDir.resolve("non_existent.txt").toString();

        assertThatThrownBy(() -> signatureService.sign(invalidPath, true))
                .isInstanceOf(java.io.IOException.class);
    }
}
