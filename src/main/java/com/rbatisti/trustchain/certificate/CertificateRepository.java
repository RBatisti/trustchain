package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;

import javax.security.auth.x500.X500Principal;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;

/**
 * Repository for managing and validating X.509 certificates in memory.
 */
public class CertificateRepository {
    private static final CertificateRepository instance = new CertificateRepository();
    private final Map<X500Principal, X509Certificate> repository = new HashMap<>();

    private CertificateRepository() {}

    /**
     * Retrieves the singleton instance of the repository.
     *
     * @return The CertificateRepository instance.
     */
    public static CertificateRepository getInstance() {
        return instance;
    }

    /**
     * Adds a certificate to the repository.
     *
     * @param certificate The X.509 certificate to add.
     */
    public void addCertificate(X509Certificate certificate) {
        if (certificate != null) {
            repository.put(certificate.getSubjectX500Principal(), certificate);
        }
    }

    /**
     * Retrieves a certificate by its Subject DN.
     *
     * @param principal The Subject DN of the certificate.
     * @return The X509Certificate, or null if not found.
     */
    public X509Certificate getCertificate(X500Principal principal) {
        return repository.get(principal);
    }

    /**
     * Verifies if the certificate chains to an explicitly trusted root CA.
     *
     * @param certificate The starting certificate to validate.
     * @return True if the chain reaches a trusted root, false otherwise.
     */
    public boolean isTrustedAnchor(X509Certificate certificate) {
        if (certificate == null) {
            return false;
        }

        int maxDepth = 10;
        int currentDepth = 0;

        while (currentDepth < maxDepth) {
            X500Principal subject = certificate.getSubjectX500Principal();
            X500Principal issuer = certificate.getIssuerX500Principal();

            if (subject.equals(issuer)) {
                try {
                    certificate.verify(certificate.getPublicKey());
                    return certificate.getSerialNumber().equals(Constants.ROOT_SERIAL_NUMBER);
                } catch (Exception e) {
                    return false;
                }
            }

            X509Certificate parent = repository.get(issuer);
            if (parent == null) {
                return false;
            }

            try {
                certificate.verify(parent.getPublicKey());
            } catch (Exception e) {
                return false;
            }

            certificate = parent;
            currentDepth++;
        }

        return false;
    }

    /**
     * Removes all certificates stored in the repository.
     */
    public void reset() {
        this.repository.clear();
    }
}
