package com.rbatisti.trustchain.validation.client;

import com.rbatisti.trustchain.certificate.CertificateUtils;
import com.rbatisti.trustchain.revocation.RevocationUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.Optional;

/**
 * HTTP client for fetching certificates and CRLs from the Repository service.
 */
@Component
public class RepositoryClient {

    private static final Logger log = LoggerFactory.getLogger(RepositoryClient.class);

    @Value("${trustchain.repository.url}")
    private String repositoryUrl;

    private final RestTemplate restTemplate;

    public RepositoryClient(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    /**
     * Fetches a certificate by its serial number (hex, no leading zeros).
     */
    public Optional<X509Certificate> getCertificateBySerial(String serial) {
        return fetchCertificate(repositoryUrl + "/api/v1/repository/certificates/" + serial);
    }

    /**
     * Fetches the active certificate for a given subject DN.
     * Used at startup to load CA certificates into the trust store.
     */
    public Optional<X509Certificate> getCertificateBySubjectDn(String subjectDn) {
        return fetchCertificate(repositoryUrl + "/api/v1/repository/certificates/active?subjectDn=" + subjectDn);
    }

    /**
     * Fetches the latest CRL for a given issuer DN.
     */
    @SuppressWarnings("unchecked")
    public Optional<X509CRL> getCrlByIssuerDn(String issuerDn) {
        String url = repositoryUrl + "/api/v1/repository/crls/latest?issuerDn=" + issuerDn;
        try {
            Map<String, Object> body = restTemplate.getForObject(url, Map.class);
            if (body == null) return Optional.empty();

            String pem = (String) body.get("pemData");
            if (pem == null) return Optional.empty();

            X509CRL crl = RevocationUtils.parsePem(pem);

            return Optional.of(crl);
        } catch (HttpClientErrorException.NotFound e) {
            return Optional.empty();
        } catch (Exception e) {
            log.warn("Could not fetch CRL for issuer '{}': {}", issuerDn, e.getMessage());
            return Optional.empty();
        }
    }

    @SuppressWarnings("unchecked")
    private Optional<X509Certificate> fetchCertificate(String url) {
        try {
            Map<String, Object> body = restTemplate.getForObject(url, Map.class);
            if (body == null) return Optional.empty();

            String pem = (String) body.get("pemData");
            if (pem == null) return Optional.empty();

            return Optional.of(CertificateUtils.parsePem(pem));
        } catch (HttpClientErrorException.NotFound e) {
            return Optional.empty();
        } catch (Exception e) {
            log.warn("Could not fetch certificate from '{}': {}", url, e.getMessage());
            return Optional.empty();
        }
    }
}
