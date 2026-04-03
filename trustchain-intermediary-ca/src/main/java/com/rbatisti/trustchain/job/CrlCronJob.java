package com.rbatisti.trustchain.job;

import com.rbatisti.trustchain.dto.CrlIntegrationDto.CrlPublishRequest;
import com.rbatisti.trustchain.dto.CrlIntegrationDto.RevokedCertificateResponse;
import com.rbatisti.trustchain.revocation.RevocationService;
import com.rbatisti.trustchain.revocation.RevocationUtils;
import com.rbatisti.trustchain.service.CryptoService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;

@Component
public class CrlCronJob {

    private static final Logger log = LoggerFactory.getLogger(CrlCronJob.class);

    private static final String ISSUER_DN = "CN=INTERMEDIARY-CA";

    private final RestTemplate restTemplate;
    private final CryptoService cryptoService;

    @Value("${trustchain.repository.url}")
    private String repositoryUrl;

    public CrlCronJob(RestTemplate restTemplate, CryptoService cryptoService) {
        this.restTemplate = restTemplate;
        this.cryptoService = cryptoService;
    }

    @Scheduled(fixedRate = 60_000)
    public void generateAndPublishCrl() {
        if (!cryptoService.isBootstrapped()) {
            log.warn("Skipping CRL generation — Intermediary CA not yet bootstrapped.");
            return;
        }

        try {
            long nextCrlNumber = fetchNextCrlNumber();

            List<RevokedCertificateResponse> revokedList = fetchRevokedCertificates();
            log.info("Generating CRL #{} with {} revoked entries.", nextCrlNumber, revokedList.size());

            X509Certificate caCertificate = cryptoService.getCertificate();
            PrivateKey caPrivateKey = cryptoService.getKeyPair().getPrivate();

            RevocationService revocationService = new RevocationService(caPrivateKey, caCertificate);
            X509CRL crl = revocationService.generateCRL(revokedList, BigInteger.valueOf(nextCrlNumber));

            CrlPublishRequest requestBody = new CrlPublishRequest(
                    ISSUER_DN,
                    nextCrlNumber,
                    crl.getThisUpdate().toInstant(),
                    crl.getNextUpdate().toInstant(),
                    RevocationUtils.toPem(crl)
            );

            restTemplate.postForEntity(repositoryUrl + "/api/v1/repository/crls", requestBody, String.class);
            log.info("CRL #{} published successfully.", nextCrlNumber);

        } catch (Exception e) {
            log.error("Failed to generate/publish CRL: {}", e.getMessage(), e);
        }
    }

    @SuppressWarnings("unchecked")
    private long fetchNextCrlNumber() {
        try {
            String url = repositoryUrl + "/api/v1/repository/crls/latest?issuerDn=" + ISSUER_DN;
            Map<String, Object> body = restTemplate.getForObject(url, Map.class);
            if (body != null && body.get("crlNumber") instanceof Number n) {
                return n.longValue() + 1;
            }
        } catch (HttpClientErrorException.NotFound e) {
            // No CRL published yet — start from 1
        } catch (Exception e) {
            log.warn("Could not fetch latest CRL number, defaulting to 1: {}", e.getMessage());
        }
        return 1L;
    }

    private List<RevokedCertificateResponse> fetchRevokedCertificates() {
        String url = repositoryUrl + "/api/v1/repository/certificates/revoked?issuerDn=" + ISSUER_DN;
        List<RevokedCertificateResponse> result = restTemplate.exchange(
                url, HttpMethod.GET, null,
                new ParameterizedTypeReference<List<RevokedCertificateResponse>>() {}
        ).getBody();
        return result != null ? result : List.of();
    }
}
