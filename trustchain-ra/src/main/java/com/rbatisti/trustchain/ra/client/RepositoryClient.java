package com.rbatisti.trustchain.ra.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import java.util.Map;
import java.util.Optional;

/**
 * HTTP client for querying the Repository service.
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
     * Checks whether an ACTIVE certificate already exists for the given subject DN.
     */
    public boolean hasActiveCertificate(String subjectDn) {
        String url = repositoryUrl + "/api/v1/repository/certificates/active?subjectDn=" + subjectDn;
        try {
            ResponseEntity<Void> response = restTemplate.getForEntity(url, Void.class);
            return response.getStatusCode().is2xxSuccessful();
        } catch (HttpClientErrorException.NotFound e) {
            return false;
        } catch (Exception e) {
            log.warn("Could not check subject DN in repository: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Checks whether any certificate already uses the given public key (SHA-256 hash of DER-encoded key).
     */
    public boolean hasPublicKey(String publicKeyHash) {
        String url = repositoryUrl + "/api/v1/repository/certificates/pubkey?hash=" + publicKeyHash;
        try {
            ResponseEntity<Void> response = restTemplate.getForEntity(url, Void.class);
            return response.getStatusCode().is2xxSuccessful();
        } catch (HttpClientErrorException.NotFound e) {
            return false;
        } catch (Exception e) {
            log.warn("Could not check public key hash in repository: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Fetches the PEM data of an ACTIVE certificate by serial number.
     * Returns empty if the certificate is not found or not ACTIVE.
     */
    @SuppressWarnings("unchecked")
    public Optional<String> getActiveCertificatePem(String serialNumber) {
        String url = repositoryUrl + "/api/v1/repository/certificates/" + serialNumber;
        try {
            ResponseEntity<Map> response = restTemplate.getForEntity(url, Map.class);
            Map<String, Object> body = response.getBody();
            if (body == null) return Optional.empty();

            String status = (String) body.get("status");
            if (!"ACTIVE".equals(status)) return Optional.empty();

            return Optional.ofNullable((String) body.get("pemData"));
        } catch (HttpClientErrorException.NotFound e) {
            return Optional.empty();
        } catch (Exception e) {
            log.warn("Could not fetch certificate from repository: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Requests the repository to mark the given certificate as revoked (reason: 0 — unspecified).
     */
    public void revokeCertificate(String serialNumber) {
        String url = repositoryUrl + "/api/v1/repository/certificates/" + serialNumber + "/revoke";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<Map<String, Object>> request = new HttpEntity<>(Map.of("reason", 0), headers);

        restTemplate.exchange(url, HttpMethod.PATCH, request, Void.class);
    }
}
