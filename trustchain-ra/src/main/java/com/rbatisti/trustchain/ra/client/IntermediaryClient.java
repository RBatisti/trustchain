package com.rbatisti.trustchain.ra.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

/**
 * HTTP client for forwarding CSRs to the Intermediary CA signing endpoint.
 */
@Component
public class IntermediaryClient {

    private static final Logger log = LoggerFactory.getLogger(IntermediaryClient.class);

    @Value("${trustchain.intermediary.url}")
    private String intermediaryUrl;

    private final RestTemplate restTemplate;

    public IntermediaryClient(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    /**
     * Forwards a CSR PEM to the Intermediary CA and returns the signed certificate PEM.
     *
     * @param csrPem PEM-encoded PKCS#10 certificate signing request.
     * @return PEM-encoded signed X.509 certificate.
     */
    public String signCsr(String csrPem) {
        String url = intermediaryUrl + "/sign";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.TEXT_PLAIN);
        HttpEntity<String> request = new HttpEntity<>(csrPem, headers);

        ResponseEntity<String> response = restTemplate.postForEntity(url, request, String.class);

        if (!response.getStatusCode().is2xxSuccessful()) {
            throw new RuntimeException("Intermediary CA returned error: " + response.getStatusCode());
        }

        log.info("Received signed certificate from Intermediary CA.");
        return response.getBody();
    }
}
