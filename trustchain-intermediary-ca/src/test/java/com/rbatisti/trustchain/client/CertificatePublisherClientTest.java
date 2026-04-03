package com.rbatisti.trustchain.client;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestTemplate;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CertificatePublisherClientTest {

    @Mock
    private RestTemplate restTemplate;

    @Mock
    private X509Certificate certificate;

    @Mock
    private PublicKey publicKey;

    private CertificatePublisherClient client;
    private final String repoUrl = "http://localhost:8080";

    @BeforeEach
    void setUp() {
        client = new CertificatePublisherClient(repoUrl, restTemplate);
    }

    @Test
    void shouldPublishCertificateSuccessfully() {
        // Arrange
        String pemData = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----";

        when(certificate.getSerialNumber()).thenReturn(BigInteger.valueOf(12345));
        when(certificate.getSubjectX500Principal()).thenReturn(new X500Principal("CN=Test Subject"));
        when(certificate.getIssuerX500Principal()).thenReturn(new X500Principal("CN=Test Issuer"));
        when(certificate.getNotBefore()).thenReturn(new Date());
        when(certificate.getNotAfter()).thenReturn(new Date());
        when(certificate.getPublicKey()).thenReturn(publicKey);
        when(publicKey.getEncoded()).thenReturn(new byte[]{1, 2, 3});

        ResponseEntity<String> mockResponse = new ResponseEntity<>("OK", HttpStatus.CREATED);
        when(restTemplate.postForEntity(eq(repoUrl + "/api/v1/repository/certificates"), any(HttpEntity.class), eq(String.class)))
                .thenReturn(mockResponse);

        client.publishCertificate(certificate, pemData);

        ArgumentCaptor<HttpEntity<Map<String, Object>>> captor = ArgumentCaptor.forClass(HttpEntity.class);
        verify(restTemplate).postForEntity(eq(repoUrl + "/api/v1/repository/certificates"), captor.capture(), eq(String.class));

        Map<String, Object> body = captor.getValue().getBody();
        assertEquals("CN=Test Subject", body.get("subjectDn"));
        assertEquals("ACTIVE", body.get("status"));
        assertEquals(pemData, body.get("pemData"));
    }
}