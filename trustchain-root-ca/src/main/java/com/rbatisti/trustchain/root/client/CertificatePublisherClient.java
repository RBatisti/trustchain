package com.rbatisti.trustchain.root.client;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.hash.HashService;
import com.rbatisti.trustchain.utils.Utils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.*;
import org.springframework.web.client.RestTemplate;

import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;

public class CertificatePublisherClient {

    private static final Logger log = LoggerFactory.getLogger(CertificatePublisherClient.class);

    private final String repositoryUrl;
    private final RestTemplate restTemplate;

    public CertificatePublisherClient(String repositoryUrl, RestTemplate restTemplate) {
        this.repositoryUrl = repositoryUrl;
        this.restTemplate = restTemplate;
    }

    public void publishCertificate(X509Certificate cert, String pemData) {
        String url = repositoryUrl + "/api/v1/repository/certificates";

        Map<String, Object> body = new HashMap<>();
        body.put("serialNumber", Utils.toHexSerial(cert.getSerialNumber()));
        body.put("subjectDn", cert.getSubjectX500Principal().getName());
        body.put("issuerDn", cert.getIssuerX500Principal().getName());
        body.put("notBefore", cert.getNotBefore().toInstant().toString());
        body.put("notAfter", cert.getNotAfter().toInstant().toString());
        body.put("pemData", pemData);
        body.put("status", "ACTIVE");

        try {
            String publicKeyHash = new HashService(Constants.HASH_ALGORITHM)
                    .hexHash(cert.getPublicKey().getEncoded());
            body.put("publicKeyHash", publicKeyHash);
        } catch (Exception e) {
            log.warn("Could not compute public key hash: {}", e.getMessage());
        }

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<Map<String, Object>> request = new HttpEntity<>(body, headers);

        try {
            ResponseEntity<String> response = restTemplate.postForEntity(url, request, String.class);
            if (response.getStatusCode().is2xxSuccessful()) {
                log.info("Certificate published. Subject: {}, Serial: {}",
                        cert.getSubjectX500Principal().getName(),
                        Utils.toHexSerial(cert.getSerialNumber()));
            } else {
                log.warn("Repository returned {} when publishing certificate", response.getStatusCode());
            }
        } catch (Exception e) {
            log.warn("Could not publish certificate to repository: {}", e.getMessage());
        }
    }
}
