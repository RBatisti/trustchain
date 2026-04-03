package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.key.KeyPairGeneratorService;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.util.Date;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

public class CertificateProfileTest {

    private X509v3CertificateBuilder builder;
    private KeyPair keyPair;

    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() {
        keyPair = KeyPairGeneratorService.generate(Constants.ROOT_KEY_SIZE);
        SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded());

        builder = new X509v3CertificateBuilder(
                new X500Name(Constants.ROOT_NAME),
                BigInteger.ONE,
                new Date(),
                new Date(System.currentTimeMillis() + 86400000L),
                new X500Name(Constants.ROOT_NAME),
                keyInfo
        );
    }

    @Test
    public void testRootCaExtensionsAreAppliedCorrectly() throws Exception {
        CertificateProfile.ROOT_CA.applyExtensions(builder);

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(keyPair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);

        // Check BasicConstraints (CA = true, pathLen = 1)
        Extension basicConstraintsExt = holder.getExtension(Extension.basicConstraints);
        BasicConstraints basicConstraints = BasicConstraints.getInstance(basicConstraintsExt.getParsedValue());

        assertThat(basicConstraints.isCA()).isTrue();
        assertThat(basicConstraints.getPathLenConstraint().intValue()).isEqualTo(1);

        // Check KeyUsage (keyCertSign, cRLSign)
        Extension keyUsageExt = holder.getExtension(Extension.keyUsage);
        KeyUsage keyUsage = KeyUsage.getInstance(keyUsageExt.getParsedValue());
        assertThat(keyUsage.hasUsages(KeyUsage.keyCertSign | KeyUsage.cRLSign)).isTrue();
    }

    @Test
    public void testIntermediaryCaExtensionsAreAppliedCorrectly() throws Exception {
        CertificateProfile.INTERMEDIARY_CA.applyExtensions(builder);

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(keyPair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);

        // Check BasicConstraints (CA = true, pathLen = 0)
        Extension basicConstraintsExt = holder.getExtension(Extension.basicConstraints);
        BasicConstraints basicConstraints = BasicConstraints.getInstance(basicConstraintsExt.getParsedValue());

        assertThat(basicConstraints.isCA()).isTrue();
        assertThat(basicConstraints.getPathLenConstraint().intValue()).isEqualTo(0);

        // Check KeyUsage (keyCertSign, cRLSign)
        Extension keyUsageExt = holder.getExtension(Extension.keyUsage);
        KeyUsage keyUsage = KeyUsage.getInstance(keyUsageExt.getParsedValue());
        assertThat(keyUsage.hasUsages(KeyUsage.keyCertSign | KeyUsage.cRLSign)).isTrue();
    }

    @Test
    public void testEndEntityExtensionsAreAppliedCorrectly() throws Exception {
        CertificateProfile.END_ENTITY.applyExtensions(builder);

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(keyPair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);

        // Check BasicConstraints (CA = false)
        Extension basicConstraintsExt = holder.getExtension(Extension.basicConstraints);
        BasicConstraints basicConstraints = BasicConstraints.getInstance(basicConstraintsExt.getParsedValue());

        assertThat(basicConstraints.isCA()).isFalse();

        // Check KeyUsage (digitalSignature, keyEncipherment)
        Extension keyUsageExt = holder.getExtension(Extension.keyUsage);
        KeyUsage keyUsage = KeyUsage.getInstance(keyUsageExt.getParsedValue());
        assertThat(keyUsage.hasUsages(KeyUsage.digitalSignature | KeyUsage.keyEncipherment)).isTrue();

        // Check ExtendedKeyUsage
        Extension extendedKeyUsageExt = holder.getExtension(Extension.extendedKeyUsage);
        ExtendedKeyUsage extendedKeyUsage = ExtendedKeyUsage.getInstance(extendedKeyUsageExt.getParsedValue());
        assertThat(extendedKeyUsage.hasKeyPurposeId(KeyPurposeId.id_kp_serverAuth)).isTrue();
    }
}
