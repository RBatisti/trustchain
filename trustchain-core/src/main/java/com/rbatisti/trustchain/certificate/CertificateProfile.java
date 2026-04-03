package com.rbatisti.trustchain.certificate;

import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;

/**
 * Defines the operational profiles for X.509 certificates within a Public Key Infrastructure (PKI).
 * This enum dictates which X.509 v3 extensions are applied during the certificate creation process.
 */
public enum CertificateProfile {

    /**
     * Profile for a Root Certificate Authority (CA).
     * Configured with basic constraints identifying it as a CA with a maximum path length of 1.
     */
    ROOT_CA,

    /**
     * Profile for an Intermediary Certificate Authority (CA).
     * Configured with basic constraints identifying it as a CA with a maximum path length of 0.
     */
    INTERMEDIARY_CA,

    /**
     * Profile for an end-entity (e.g., a server or client).
     * Configured with basic constraints identifying it is not a CA, meaning it cannot sign other certificates.
     * Includes key usages for digital signatures and key encipherment, and extended key usage for server authentication.
     */
    END_ENTITY;

    /**
     * Applies the required X.509 v3 extensions to the certificate builder based on the current profile.
     *
     * @param builder The X509v3CertificateBuilder instance to which the extensions will be added.
     * @throws Exception If an error occurs while adding the extensions.
     */
    public void applyExtensions(X509v3CertificateBuilder builder) throws Exception {
        switch (this) {

            case ROOT_CA:
                builder.addExtension(
                        Extension.basicConstraints,
                        true,
                        new BasicConstraints(1)
                );
                addCaKeyUsage(builder);
                break;

            case INTERMEDIARY_CA:
                builder.addExtension(
                        Extension.basicConstraints,
                        true,
                        new BasicConstraints(0)
                );
                addCaKeyUsage(builder);
                break;

            case END_ENTITY:
                builder.addExtension(
                        Extension.basicConstraints,
                        true,
                        new BasicConstraints(false)
                );
                builder.addExtension(
                        Extension.keyUsage,
                        true,
                        new KeyUsage(
                                KeyUsage.digitalSignature |
                                        KeyUsage.keyEncipherment
                        )
                );
                builder.addExtension(
                        Extension.extendedKeyUsage,
                        false,
                        new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
                );
                break;
        }
    }

    /**
     * Helper method to add the standard key usages required by a Certificate Authority (CA).
     * Adds keyCertSign (for signing other certificates) and cRLSign (for signing Certificate Revocation Lists).
     *
     * @param builder The X509v3CertificateBuilder instance.
     * @throws Exception If an error occurs while adding the extension.
     */
    private void addCaKeyUsage(X509v3CertificateBuilder builder) throws Exception {
        builder.addExtension(
                Extension.keyUsage,
                true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)
        );
    }
}
