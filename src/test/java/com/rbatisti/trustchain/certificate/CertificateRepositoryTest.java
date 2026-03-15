package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

public class CertificateRepositoryTest {

    private CertificateRepository repository;
    private CertificateService certificateService;

    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() {
        repository = CertificateRepository.getInstance();
        repository.reset();
        certificateService = new CertificateService();
    }

    @Test
    public void testAddAndGetCertificate() {
        KeyPair keyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        X509Certificate cert = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                keyPair.getPublic(),
                keyPair.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.USER_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        repository.addCertificate(cert);
        X509Certificate retrieved = repository.getCertificate(new X500Principal(Constants.USER_NAME));

        // Check if the certificate was saved and read correctly
        assertThat(retrieved).isNotNull();
        assertThat(retrieved.getSerialNumber()).isEqualTo(Constants.USER_SERIAL_NUMBER);
        assertThat(retrieved).isEqualTo(cert);
    }

    @Test
    public void testIsTrustedAnchorWithValidChain() {
        // Root CA
        KeyPair rootKeys = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);
        X509Certificate rootCert = certificateService.generateCertificate(
                CertificateProfile.ROOT_CA,
                rootKeys.getPublic(),
                rootKeys.getPrivate(),
                Constants.ROOT_SERIAL_NUMBER,
                Constants.ROOT_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // Intermediary CA
        KeyPair intermediaryKeys = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        X509Certificate interCert = certificateService.generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                intermediaryKeys.getPublic(),
                rootKeys.getPrivate(),
                Constants.INTERMEDIARY_SERIAL_NUMBER,
                Constants.INTERMEDIARY_NAME,
                Constants.ROOT_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        // User
        KeyPair userKeys = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        X509Certificate userCert = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                userKeys.getPublic(),
                intermediaryKeys.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                Constants.INTERMEDIARY_NAME,
                Constants.CERTIFICATE_VALIDITY
        );

        repository.addCertificate(rootCert);
        repository.addCertificate(interCert);
        repository.addCertificate(userCert);

        // Check the Trust Anchor
        assertThat(repository.isTrusted(userCert)).isTrue();
    }

    @Test
    public void testIsTrustedAnchorFailsWhenChainIsBroken() {
        KeyPair userKeys = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        X509Certificate lonelyCert = certificateService.generateCertificate(
                CertificateProfile.END_ENTITY,
                userKeys.getPublic(),
                userKeys.getPrivate(),
                Constants.USER_SERIAL_NUMBER,
                Constants.USER_NAME,
                "CN=Unknown Issuer",
                Constants.CERTIFICATE_VALIDITY
        );

        // Certificate without parent in the repository cannot be reliable
        assertThat(repository.isTrusted(lonelyCert)).isFalse();
    }
}