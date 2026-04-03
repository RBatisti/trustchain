package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;

public class CertificateServiceTest {

    private CertificateService certificateService;

    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() {
        certificateService = new CertificateService();
    }

    @Test
    public void testGenerateRootCertificate() {
        KeyPair rootKeys = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);

        X509Certificate rootCertificate = certificateService.generateCertificate(
                CertificateProfile.ROOT_CA,
                rootKeys.getPublic(),
                rootKeys.getPrivate(),
                BigInteger.ONE,
                Constants.ROOT_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        assertThat(rootCertificate).isNotNull();
        assertThat(rootCertificate.getSerialNumber()).isEqualTo(BigInteger.ONE);
        assertThat(rootCertificate.getSubjectX500Principal().getName()).isEqualTo(Constants.ROOT_NAME);
        assertThat(rootCertificate.getIssuerX500Principal().getName()).isEqualTo(Constants.ROOT_NAME);

        // Check if self-signed
        try {
            rootCertificate.verify(rootKeys.getPublic());
        } catch (Exception e) {
            throw new AssertionError("Root CA signature should be valid", e);
        }
    }

    @Test
    public void testCertificateSignatureFailsWithWrongKey() {
        KeyPair correctKeys = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);
        KeyPair wrongKeys   = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);

        X509Certificate cert = certificateService.generateCertificate(
                CertificateProfile.ROOT_CA,
                correctKeys.getPublic(),
                correctKeys.getPrivate(),
                Constants.ROOT_SERIAL_NUMBER,
                Constants.ROOT_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // Verification must fail when using a key pair that didn't sign the certificate
        assertThatThrownBy(() -> cert.verify(wrongKeys.getPublic()))
                .isInstanceOf(Exception.class);
    }

    @Test
    public void testGenerateUserCertificateSignedByIntermediary() {
        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        KeyPair userKeys = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);

        X509Certificate userCertificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                userKeys.getPublic(),
                intermediaryKeys.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.INTERMEDIARY_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        assertThat(userCertificate).isNotNull();
        assertThat(userCertificate.getSerialNumber()).isEqualTo(Constants.USER_SERIAL_NUMBER);
        assertThat(userCertificate.getSubjectX500Principal().getName()).isEqualTo(Constants.USER_NAME);
        assertThat(userCertificate.getIssuerX500Principal().getName()).isEqualTo(Constants.INTERMEDIARY_NAME);

        // Verify that the user certificate was correctly signed by the intermediary authority
        try {
            userCertificate.verify(intermediaryKeys.getPublic());
        } catch (Exception e) {
            throw new AssertionError("User signature should be validated by the intermediary key", e);
        }
    }

    @Test
    public void testCertificateValidityPeriod() {
        KeyPair keys = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        int days = Constants.CERTIFICATE_VALIDITY;

        X509Certificate certificate = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                keys.getPublic(),
                keys.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.USER_NAME,
                days
        );

        assertThat(certificate).isNotNull();

        // Check if current date is within the validity range
        assertThat(certificate.getNotBefore()).isBeforeOrEqualTo(new java.util.Date());
        assertThat(certificate.getNotAfter()).isAfter(certificate.getNotBefore());

        // Validate the specific number of days
        long diffMs = certificate.getNotAfter().getTime() - certificate.getNotBefore().getTime();
        long diffDays = diffMs / (1000 * 60 * 60 * 24);
        assertThat(diffDays).isEqualTo(days);
    }
}
