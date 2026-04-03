package com.rbatisti.trustchain.root.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

/**
 * HTTP client that communicates with the Intermediary CA service.
 */
@Component
public class IntermediaryCAClient {

    private static final Logger log = LoggerFactory.getLogger(IntermediaryCAClient.class);

    public IntermediaryCAClient(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    @Value("${root-ca.intermediary-ca-url}")
    private String intermediaryUrl;

    private final RestTemplate restTemplate;

    /**
     * Polls the Intermediary CA until it is healthy (ready to serve the CSR).
     */
    public void waitForIntermediaryCA(int maxRetries, long delayMs) throws InterruptedException {
        String healthUrl = intermediaryUrl + "/health";
        log.info("Waiting for Intermediary CA at {}...", healthUrl);

        for (int attempt = 1; attempt <= maxRetries; attempt++) {
            try {
                ResponseEntity<String> response = restTemplate.getForEntity(healthUrl, String.class);
                if (response.getStatusCode() == HttpStatus.OK) {
                    log.info("Intermediary CA is ready.");
                    return;
                }
            } catch (Exception e) {
                log.debug("Attempt {}/{} — Intermediary CA not reachable yet: {}", attempt, maxRetries, e.getMessage());
            }
            Thread.sleep(delayMs);
        }

        throw new RuntimeException("Intermediary CA did not become ready after " + maxRetries + " attempts.");
    }

    /**
     * Fetches the CSR (PEM) from the Intermediary CA.
     */
    public String fetchCsr() {
        String url = intermediaryUrl + "/csr";
        log.info("Fetching CSR from: {}", url);
        ResponseEntity<String> response = restTemplate.getForEntity(url, String.class);
        if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
            throw new RuntimeException("Failed to fetch CSR. Status: " + response.getStatusCode());
        }
        log.info("CSR received successfully.");
        return response.getBody();
    }

    /**
     * Delivers the signed certificate (PEM) back to the Intermediary CA.
     */
    public void deliverCertificate(String certificatePem) {
        String url = intermediaryUrl + "/certificate";
        log.info("Delivering signed certificate to: {}", url);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.TEXT_PLAIN);
        HttpEntity<String> request = new HttpEntity<>(certificatePem, headers);

        ResponseEntity<String> response = restTemplate.postForEntity(url, request, String.class);
        if (!response.getStatusCode().is2xxSuccessful()) {
            throw new RuntimeException("Failed to deliver certificate. Status: " + response.getStatusCode());
        }
        log.info("Signed certificate delivered. Response: {}", response.getBody());
    }
}
