package com.rbatisti.trustchain.validation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.dto.CrlIntegrationDto.RevokedCertificateResponse;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import com.rbatisti.trustchain.revocation.RevocationService;
import com.rbatisti.trustchain.signature.SignatureService;
import com.rbatisti.trustchain.utils.Utils;
import com.rbatisti.trustchain.validation.model.ValidationResult;
import com.rbatisti.trustchain.validation.service.ValidationService;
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
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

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
    private Function<X500Principal, Optional<X509Certificate>> certLookup;

    private Path testFilePath;

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
        CertificateService certificateService = new CertificateService();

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

        Map<X500Principal, X509Certificate> trustMap = new HashMap<>();
        trustMap.put(rootCertificate.getSubjectX500Principal(), rootCertificate);
        trustMap.put(intermediaryCertificate.getSubjectX500Principal(), intermediaryCertificate);
        trustMap.put(userCertificate.getSubjectX500Principal(), userCertificate);
        certLookup = principal -> Optional.ofNullable(trustMap.get(principal));

        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        emptyCrl = revocationService.generateCRL();

        testFilePath = tempDir.resolve("test_validation.txt");
        Utils.saveFile("Data to validate".getBytes(), testFilePath.toString());

        validationService = new ValidationService();
    }

    private CMSSignedData createValidSignedData() throws Exception {
        return new SignatureService(userCertificate, userKeyPair.getPrivate())
                .sign(testFilePath.toString(), true);
    }

    @Test
    public void testVerifyValidForPerfectSignature() throws Exception {
        ValidationResult result = validationService.verifySign(userCertificate, createValidSignedData(), emptyCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.VALID);
    }

    @Test
    public void testVerifyCertificateRevokedAfterSigningIsValid() throws Exception {
        CMSSignedData validSignedData = createValidSignedData();
        sleep(1000);

        RevokedCertificateResponse entry = new RevokedCertificateResponse();
        entry.serialNumber = Utils.toHexSerial(userCertificate.getSerialNumber());
        entry.revocationDate = Instant.now();
        entry.revocationReason = 0;

        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        X509CRL revokedAfterCrl = revocationService.generateCRL(List.of(entry), BigInteger.TWO);

        ValidationResult result = validationService.verifySign(userCertificate, validSignedData, revokedAfterCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.VALID);
    }

    @Test
    public void testVerifyWithoutSigners() throws Exception {
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addCertificates(new JcaCertStore(Collections.singletonList(userCertificate)));
        CMSTypedData dataToSign = new CMSProcessableByteArray(Utils.readFile(testFilePath.toString()));
        CMSSignedData signedData = generator.generate(dataToSign, true);

        ValidationResult result = validationService.verifySign(userCertificate, signedData, emptyCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.NO_SIGNERS_FOUND);
    }

    @Test
    public void testVerifyMissingSigningTime() throws Exception {
        CMSTypedData dataToSign = new CMSProcessableByteArray(Utils.readFile(testFilePath.toString()));
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();

        ContentSigner contentSigner = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(userKeyPair.getPrivate());
        SignerInfoGenerator signerInfoGenerator = new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().build())
                .setDirectSignature(true)
                .build(contentSigner, userCertificate);

        generator.addSignerInfoGenerator(signerInfoGenerator);
        generator.addCertificates(new JcaCertStore(Collections.singletonList(userCertificate)));

        CMSSignedData noTimeSignedData = generator.generate(dataToSign, true);

        ValidationResult result = validationService.verifySign(userCertificate, noTimeSignedData, emptyCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.MISSING_SIGNING_TIME);
    }

    @Test
    public void testVerifyCrlExpiredAtSigningTime() throws Exception {
        long now = System.currentTimeMillis();
        Date thisUpdate = new Date(now - 86400000L * 10);
        Date nextUpdate = new Date(now - 86400000L * 5);

        JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(intermediaryCertificate, thisUpdate);
        crlBuilder.setNextUpdate(nextUpdate);
        X509CRL expiredCrl = new JcaX509CRLConverter().getCRL(
                crlBuilder.build(new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(intermediaryKeyPair.getPrivate()))
        );

        ValidationResult result = validationService.verifySign(userCertificate, createValidSignedData(), expiredCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.CRL_EXPIRED_AT_SIGNING_TIME);
    }

    @Test
    public void testVerifyCrlIssuerMismatch() throws Exception {
        KeyPair wrongCaKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        X509Certificate wrongCaCertificate = new CertificateService().generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                wrongCaKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                BigInteger.TEN,
                "CN=INTERMEDIARY-CA-2",
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        RevocationService revocationService = new RevocationService(wrongCaKeyPair.getPrivate(), wrongCaCertificate);
        X509CRL crl = revocationService.generateCRL();

        ValidationResult result = validationService.verifySign(userCertificate, createValidSignedData(), crl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.CRL_ISSUER_MISMATCH);
    }

    @Test
    public void testVerifyInvalidCryptographicSignature() throws Exception {
        KeyPair wrongPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        CMSSignedData tamperedSignedData = new SignatureService(userCertificate, wrongPair.getPrivate())
                .sign(testFilePath.toString(), true);

        ValidationResult result = validationService.verifySign(userCertificate, tamperedSignedData, emptyCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.INVALID_CRYPTOGRAPHIC_SIGNATURE);
    }

    @Test
    public void testVerifyCertificateExpiredOrNotYetValid() throws Exception {
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 86400000L * 10);
        Date notAfter  = new Date(now - 86400000L * 5);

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

        Map<X500Principal, X509Certificate> localMap = new HashMap<>();
        localMap.put(rootCertificate.getSubjectX500Principal(), rootCertificate);
        localMap.put(intermediaryCertificate.getSubjectX500Principal(), intermediaryCertificate);
        localMap.put(expiredCert.getSubjectX500Principal(), expiredCert);
        Function<X500Principal, Optional<X509Certificate>> localLookup =
                principal -> Optional.ofNullable(localMap.get(principal));

        ValidationResult result = validationService.verifySign(expiredCert, createValidSignedData(), emptyCrl, localLookup);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_EXPIRED_OR_NOT_YET_VALID_AT_SIGNING);
    }

    @Test
    public void testVerifyCertificateChainInvalid() throws Exception {
        // Remove intermediary from lookup to break the chain
        Map<X500Principal, X509Certificate> brokenMap = new HashMap<>();
        brokenMap.put(rootCertificate.getSubjectX500Principal(), rootCertificate);
        brokenMap.put(userCertificate.getSubjectX500Principal(), userCertificate);
        Function<X500Principal, Optional<X509Certificate>> brokenLookup =
                principal -> Optional.ofNullable(brokenMap.get(principal));

        ValidationResult result = validationService.verifySign(userCertificate, createValidSignedData(), emptyCrl, brokenLookup);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_CHAIN_INVALID);
    }

    @Test
    public void testVerifyCertificateRevokedBeforeSigning() throws Exception {
        RevokedCertificateResponse entry = new RevokedCertificateResponse();
        entry.serialNumber = Utils.toHexSerial(userCertificate.getSerialNumber());
        entry.revocationDate = Instant.now();
        entry.revocationReason = 0;

        RevocationService revocationService = new RevocationService(intermediaryKeyPair.getPrivate(), intermediaryCertificate);
        X509CRL revokedCrl = revocationService.generateCRL(List.of(entry), BigInteger.TWO);

        sleep(1000);

        CMSSignedData lateSignedData = new SignatureService(userCertificate, userKeyPair.getPrivate())
                .sign(testFilePath.toString(), true);

        ValidationResult result = validationService.verifySign(userCertificate, lateSignedData, revokedCrl, certLookup);
        assertThat(result).isEqualTo(ValidationResult.CERTIFICATE_REVOKED_BEFORE_SIGNING);
    }
}
