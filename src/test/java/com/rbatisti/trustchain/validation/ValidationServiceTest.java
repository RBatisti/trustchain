package com.rbatisti.trustchain.validation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateRepository;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.core.CryptoUtils;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.revocation.RevocationService;
import com.rbatisti.trustchain.signature.SignatureService;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

import static java.lang.Thread.sleep;
import static org.assertj.core.api.Assertions.assertThat;

public class ValidationServiceTest {

    @TempDir
    Path tempDir;

    private KeyPair rootKeyPair;
    private KeyPair intermediaryKeyPair;
    private KeyPair userKeyPair;

    private X509Certificate rootCertificate;
    private X509Certificate intermediaryCertificate;
    private X509Certificate userCertificate;

    private X509CRL emptyCrl;
    private ValidationService validationService;

    private Path testFilePath;

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
        CertificateService certificateService = new CertificateService();

        // Generate Root CA
        rootKeyPair = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);
        rootCertificate = certificateService.generateCertificate(
                CertificateProfile.ROOT_CA,
                rootKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                Constants.ROOT_SERIAL_NUMBER,
                Constants.ROOT_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // Generate Intermediary CA
        intermediaryKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        intermediaryCertificate = certificateService.generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                intermediaryKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                Constants.INTERMEDIARY_SERIAL_NUMBER,
                Constants.INTERMEDIARY_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // Populate certificate repository with Trust Anchors
        CertificateRepository repository = CertificateRepository.getInstance();
        repository.reset();
        repository.addCertificate(rootCertificate);
        repository.addCertificate(intermediaryCertificate);

        // Generate User Certificate
        userKeyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        userCertificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                userKeyPair.getPublic(),
                intermediaryKeyPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.INTERMEDIARY_NAME,
                Constants.CERTIFICATE_VALIDITY
        );
        repository.addCertificate(userCertificate);

        // Generate an empty CRL
        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        emptyCrl = revocationService.generateCRL();

        // Prepare dummy file for signing
        testFilePath = tempDir.resolve("test_validation.txt");
        CryptoUtils.saveFile("Data to validate".getBytes(), testFilePath.toString());

        validationService = new ValidationService();
    }

    @AfterEach
    public void cleanUp() {
        CertificateRepository.getInstance().reset();
    }

    private CMSSignedData createValidSignedData() throws Exception {
        SignatureService signatureService = new SignatureService(userCertificate, userKeyPair.getPrivate());
        return signatureService.sign(testFilePath.toString(), true);
    }

    @Test
    public void testVerifyValidForPerfectSignature() throws Exception {
        CMSSignedData validSignedData = createValidSignedData();

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.VALID);
    }

    @Test
    public void testVerifyCertificateRevokedAfterSigningIsValid() throws Exception {
        CMSSignedData validSignedData = createValidSignedData();

        // Sleep to ensure the signing time is strictly before the revocation time
        sleep(1000);

        // Revoke the user certificate
        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        revocationService.addRevocationSerials(Set.of(Constants.USER_SERIAL_NUMBER));
        X509CRL revokedAfterCrl = revocationService.generateCRL();

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, revokedAfterCrl);
        assertThat(result).isEqualTo(ValidationResult.VALID);
    }

    @Test
    public void testVerifyWithoutSigners() throws Exception {
        // Manually build a CMS package without any SignerInfo
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addCertificates(new JcaCertStore(Collections.singletonList(userCertificate)));
        CMSTypedData dataToSign = new CMSProcessableByteArray(CryptoUtils.readFile(testFilePath.toString()));
        CMSSignedData signedData = generator.generate(dataToSign, true);

        ValidationResult result = validationService.verifySign(userCertificate, signedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.NO_SIGNERS_FOUND);
    }

    @Test
    public void testVerifyMissingSigningTime() throws Exception {
        CMSTypedData dataToSign = new CMSProcessableByteArray(CryptoUtils.readFile(testFilePath.toString()));
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();

        // Force a signature without authenticated attributes (which removes the SigningTime attribute)
        ContentSigner contentSigner = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(userKeyPair.getPrivate());
        SignerInfoGenerator signerInfoGenerator = new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().build())
                .setDirectSignature(true) // Omits all signed attributes entirely
                .build(contentSigner, userCertificate);

        generator.addSignerInfoGenerator(signerInfoGenerator);
        generator.addCertificates(new JcaCertStore(Collections.singletonList(userCertificate)));

        CMSSignedData noTimeSignedData = generator.generate(dataToSign, true);

        ValidationResult result = validationService.verifySign(userCertificate, noTimeSignedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.MISSING_SIGNING_TIME);
    }

    @Test
    public void testVerifyCrlExpiredAtSigningTime() throws Exception {
        long now = System.currentTimeMillis();
        Date thisUpdate = new Date(now - 86400000L * 10);
        Date nextUpdate = new Date(now - 86400000L * 5);

        // Manually build an expired CRL
        JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(intermediaryCertificate, thisUpdate);
        crlBuilder.setNextUpdate(nextUpdate);

        X509CRL expiredCrl = new JcaX509CRLConverter().getCRL(
                crlBuilder.build(new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(intermediaryKeyPair.getPrivate()))
        );

        CMSSignedData validSignedData = createValidSignedData();

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, expiredCrl);
        assertThat(result).isEqualTo(ValidationResult.CRL_EXPIRED_AT_SIGNING_TIME);
    }

    @Test
    public void testVerifyCrlIssuerMismatch() throws Exception {
        // Create a different CA
        KeyPair wrongCaKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        CertificateService certificateService = new CertificateService();
        X509Certificate wrongCaCertificate = certificateService.generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                wrongCaKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                BigInteger.TEN,
                "CN=INTERMEDIARY-CA-2",
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        CertificateRepository.getInstance().addCertificate(wrongCaCertificate);

        // Generate a CRL using the wrong CA
        RevocationService revocationService = new RevocationService(wrongCaKeyPair.getPrivate(), wrongCaCertificate);
        X509CRL crl = revocationService.generateCRL();

        CMSSignedData validSignedData = createValidSignedData();

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, crl);
        assertThat(result).isEqualTo(ValidationResult.CRL_ISSUER_MISMATCH);
    }

    @Test
    public void testVerifyInvalidCryptographicSignature() throws Exception {
        // Sign the document with a different key pair
        KeyPair wrongPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        SignatureService maliciousSignatureService = new SignatureService(userCertificate, wrongPair.getPrivate());
        CMSSignedData tamperedSignedData = maliciousSignatureService.sign(testFilePath.toString(), true);

        ValidationResult result = validationService.verifySign(userCertificate, tamperedSignedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE);
    }

    @Test
    public void testVerifyCertificateExpiredOrNotYetValid() throws Exception {
        // Create a fake certificate that was already expired
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 86400000L * 10);
        Date notAfter = new Date(now - 86400000L * 5);

        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                new X500Name(Constants.INTERMEDIARY_NAME),
                Constants.USER_SERIAL_NUMBER,
                notBefore,
                notAfter,
                new X500Name(Constants.USER_NAME),
                SubjectPublicKeyInfo.getInstance(userKeyPair.getPublic().getEncoded())
        );
        CertificateProfile.END_ENTITY.applyExtensions(builder);

        X509Certificate expiredCert = new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(intermediaryKeyPair.getPrivate()))
        );

        // Update repository
        CertificateRepository repository = CertificateRepository.getInstance();
        repository.reset();
        repository.addCertificate(rootCertificate);
        repository.addCertificate(intermediaryCertificate);
        repository.addCertificate(expiredCert);

        CMSSignedData signedData = createValidSignedData();

        // Inject the expired cert into the CMS package
        JcaCertStore certStore = new JcaCertStore(Collections.singletonList(expiredCert));
        CMSSignedData spoofedSignedData = CMSSignedData.replaceCertificatesAndCRLs(
                signedData,
                certStore,
                signedData.getCRLs(),
                signedData.getAttributeCertificates()
        );

        ValidationResult result = validationService.verifySign(expiredCert, spoofedSignedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING);
    }

    @Test
    public void testVerifyCertificateChainInvalid() throws Exception {
        // Intentionally break the chain by removing the intermediary certificate
        CertificateRepository certificateRepository = CertificateRepository.getInstance();
        certificateRepository.reset();
        certificateRepository.addCertificate(rootCertificate);
        certificateRepository.addCertificate(userCertificate);

        CMSSignedData validSignedData = createValidSignedData();

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, emptyCrl);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_CHAIN_INVALID);
    }

    @Test
    public void testVerifyCertificateRevokedBeforeSigning() throws Exception {
        // Revoke the certificate first
        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        revocationService.addRevocationSerials(Set.of(Constants.USER_SERIAL_NUMBER));
        X509CRL revokedCrl = revocationService.generateCRL();

        // Sleep to ensure the signing time happens after the revocation
        sleep(1000);

        // Attempt to validate with the revoked certificate
        SignatureService signatureService = new SignatureService(userCertificate, userKeyPair.getPrivate());
        CMSSignedData lateSignedData = signatureService.sign(testFilePath.toString(), true);

        ValidationResult result = validationService.verifySign(userCertificate, lateSignedData, revokedCrl);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_REVOKED_BEFORE_SIGNING);
    }
}
