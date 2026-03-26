package com.rbatisti.trustchain.revocation;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class RevocationServiceTest {

    private KeyPair caKeyPair;
    private X509Certificate caCertificate;

    @BeforeAll
    public static void setupProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() {
        caKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);

        CertificateService certificateService = new CertificateService();
        caCertificate = certificateService.generateCertificate(
                CertificateProfile.INTERMEDIARY_CA,
                caKeyPair.getPublic(),
                caKeyPair.getPrivate(),
                Constants.INTERMEDIARY_SERIAL_NUMBER,
                Constants.INTERMEDIARY_NAME,
                Constants.INTERMEDIARY_NAME,
                Constants.CERTIFICATE_VALIDITY
        );
    }

    @Test
    public void testPreservesData() throws Exception {
        RevocationService revocationService = new RevocationService(caKeyPair.getPrivate(), caCertificate);

        X509CRL crl = revocationService.generateCRL();

        assertThat(crl).isNotNull();
        assertThat(crl.getIssuerX500Principal()).isEqualTo(new X500Principal(Constants.INTERMEDIARY_NAME));
        assertThat(crl.getSigAlgName()).isEqualTo(Constants.SIGNATURE_ALGORITHM);

        long validityDays = (crl.getNextUpdate().getTime() - crl.getThisUpdate().getTime()) / (1000 * 60 * 60 * 24);
        assertThat(validityDays).isEqualTo(Constants.CRL_VALIDITY);
    }

    @Test
    public void testRevocationSignatureWithWrongKey() throws Exception {
        KeyPair wrongKeyPair = KeyPairGeneratorService.generate(Constants.INTERMEDIARY_KEY_SIZE);
        RevocationService revocationService = new RevocationService(caKeyPair.getPrivate(), caCertificate);

        X509CRL crl = revocationService.generateCRL();

        assertThat(crl).isNotNull();

        assertThatThrownBy(() -> crl.verify(wrongKeyPair.getPublic()))
                .isInstanceOf(SignatureException.class);
    }

    @Test
    public void testGenerateEmptyCRL() throws Exception {
        RevocationService revocationService = new RevocationService(caKeyPair.getPrivate(), caCertificate);

        X509CRL crl = revocationService.generateCRL();

        assertThat(crl).isNotNull();

        // A newly generated CRL with no requests should have a null revoked list
        assertThat(crl.getRevokedCertificates()).isNull();

        crl.verify(caKeyPair.getPublic());
    }

    @Test
    public void testGenerateCRLWithRevocations() throws Exception {
        RevocationService revocationService = new RevocationService(caKeyPair.getPrivate(), caCertificate);

        Set<BigInteger> serialsToRevoke = Set.of(BigInteger.valueOf(101), BigInteger.valueOf(102));
        revocationService.addRevocationSerials(serialsToRevoke);

        X509CRL crl = revocationService.generateCRL();

        assertThat(crl).isNotNull();
        assertThat(crl.getRevokedCertificates()).hasSize(2);

        // Verify if the specific serial numbers are present in the CRL
        assertThat(crl.getRevokedCertificate(BigInteger.valueOf(101))).isNotNull();
        assertThat(crl.getRevokedCertificate(BigInteger.valueOf(102))).isNotNull();

        // Verify a non-revoked certificate is not present
        assertThat(crl.getRevokedCertificate(BigInteger.valueOf(103))).isNull();
    }

    @Test
    public void testUpdateExistingCRL() throws Exception {
        // Create the initial CRL with one revocation
        RevocationService initialService = new RevocationService(caKeyPair.getPrivate(), caCertificate);
        initialService.addRevocationSerials(Set.of(BigInteger.valueOf(201)));
        X509CRL initialCrl = initialService.generateCRL();

        assertThat(initialCrl.getRevokedCertificates()).hasSize(1);

        // Create a new service passing the existing CRL to update it and add two new revocations
        RevocationService updateService = new RevocationService(caKeyPair.getPrivate(), caCertificate, initialCrl);
        updateService.addRevocationSerials(Set.of(BigInteger.valueOf(202), BigInteger.valueOf(203)));

        X509CRL updatedCrl = updateService.generateCRL();

        // The updated CRL must contain the old revocation and the new ones
        assertThat(updatedCrl.getRevokedCertificates()).hasSize(3);
        assertThat(updatedCrl.getRevokedCertificate(BigInteger.valueOf(201))).isNotNull();
        assertThat(updatedCrl.getRevokedCertificate(BigInteger.valueOf(202))).isNotNull();
        assertThat(updatedCrl.getRevokedCertificate(BigInteger.valueOf(203))).isNotNull();

        // Verify a non-revoked certificate is not present
        assertThat(updatedCrl.getRevokedCertificate(BigInteger.valueOf(204))).isNull();
    }

    @Test
    public void testDuplicateRevocation() throws Exception {
        RevocationService initialService = new RevocationService(caKeyPair.getPrivate(), caCertificate);

        // Add the same serial twice in the same batch
        initialService.addRevocationSerials(Set.of(BigInteger.valueOf(101)));
        initialService.addRevocationSerials(Set.of(BigInteger.valueOf(101)));

        X509CRL initialCrl = initialService.generateCRL();
        Date initialRevocationDate = initialCrl.getRevokedCertificate(BigInteger.valueOf(101)).getRevocationDate();

        assertThat(initialCrl.getRevokedCertificates()).hasSize(1);
        assertThat(initialCrl.getRevokedCertificate(BigInteger.valueOf(101))).isNotNull();

        // Introduce a delay to ensure timestamps would differ
        Thread.sleep(1000);

        RevocationService updateService = new RevocationService(caKeyPair.getPrivate(), caCertificate, initialCrl);

        // Attempt to revoke the same serial again in a subsequent CRL update
        updateService.addRevocationSerials(Set.of(BigInteger.valueOf(101)));

        X509CRL updateCrl = updateService.generateCRL();
        Date updatedRevocationDate = updateCrl.getRevokedCertificate(BigInteger.valueOf(101)).getRevocationDate();

        // Ensure no new entry was created and the original entry persists
        assertThat(updateCrl.getRevokedCertificates()).hasSize(1);
        assertThat(updateCrl.getRevokedCertificate(BigInteger.valueOf(101))).isNotNull();

        // Verify the original revocation timestamp was preserved and not overwritten
        assertThat(initialRevocationDate.getTime()).isEqualTo(updatedRevocationDate.getTime());
    }


    @Test
    public void testCRLNumberExtensionIncrementsOnUpdate() throws Exception {
        // Create the first CRL
        RevocationService initialService = new RevocationService(caKeyPair.getPrivate(), caCertificate);
        X509CRL initialCrl = initialService.generateCRL();

        // Extract the cRLNumber extension value
        byte[] initialExtBytes = initialCrl.getExtensionValue(Extension.cRLNumber.getId());
        ASN1Integer initialCrlNum = ASN1Integer.getInstance(JcaX509ExtensionUtils.parseExtensionValue(initialExtBytes));
        BigInteger initialValue = initialCrlNum.getValue();

        // Update the CRL
        RevocationService updateService = new RevocationService(caKeyPair.getPrivate(), caCertificate, initialCrl);
        X509CRL updatedCrl = updateService.generateCRL();

        // Extract the cRLNumber extension value
        byte[] updatedExtBytes = updatedCrl.getExtensionValue(Extension.cRLNumber.getId());
        ASN1Integer updatedCrlNum = ASN1Integer.getInstance(JcaX509ExtensionUtils.parseExtensionValue(updatedExtBytes));
        BigInteger updatedValue = updatedCrlNum.getValue();

        assertThat(initialValue).isNotNull();
        assertThat(updatedValue).isNotNull();

        // Check the version value after the update
        assertThat(initialValue.add(BigInteger.ONE)).isEqualTo(updatedValue);
    }
}
