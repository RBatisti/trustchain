package com.rbatisti.trustchain.root.client;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IntermediaryCAClientTest {

    @Mock RestTemplate restTemplate;

    private IntermediaryCAClient client;

    @BeforeEach
    void setUp() {
        client = new IntermediaryCAClient(restTemplate);
        ReflectionTestUtils.setField(client, "intermediaryUrl", "http://localhost:8081");
    }

    // ---- waitForIntermediaryCA ----

    @Test
    void waitForIntermediaryCA_readyOnFirstAttempt_returns() throws InterruptedException {
        when(restTemplate.getForEntity("http://localhost:8081/health", String.class))
                .thenReturn(ResponseEntity.ok("UP"));

        client.waitForIntermediaryCA(3, 0);
    }

    @Test
    void waitForIntermediaryCA_allAttemptsExhausted_throwsRuntimeException() {
        when(restTemplate.getForEntity("http://localhost:8081/health", String.class))
                .thenThrow(new ResourceAccessException("connection refused"));

        assertThatThrownBy(() -> client.waitForIntermediaryCA(2, 0))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("2 attempts");
    }

    @Test
    void waitForIntermediaryCA_failsThenSucceeds_returns() throws InterruptedException {
        when(restTemplate.getForEntity("http://localhost:8081/health", String.class))
                .thenThrow(new ResourceAccessException("not ready"))
                .thenReturn(ResponseEntity.ok("UP"));

        client.waitForIntermediaryCA(3, 0);
    }

    // ---- fetchCsr ----

    @Test
    void fetchCsr_returnsBodyOnSuccess() {
        when(restTemplate.getForEntity("http://localhost:8081/csr", String.class))
                .thenReturn(ResponseEntity.ok("-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----\n"));

        String csr = client.fetchCsr();

        assertThat(csr).contains("BEGIN CERTIFICATE REQUEST");
    }

    @Test
    void fetchCsr_nullBody_throwsRuntimeException() {
        when(restTemplate.getForEntity("http://localhost:8081/csr", String.class))
                .thenReturn(ResponseEntity.ok(null));

        assertThatThrownBy(() -> client.fetchCsr())
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to fetch CSR");
    }

    @Test
    void fetchCsr_nonSuccessStatus_throwsRuntimeException() {
        when(restTemplate.getForEntity("http://localhost:8081/csr", String.class))
                .thenReturn(ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(null));

        assertThatThrownBy(() -> client.fetchCsr())
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to fetch CSR");
    }

    // ---- deliverCertificate ----

    @Test
    void deliverCertificate_success_doesNotThrow() {
        when(restTemplate.postForEntity(eq("http://localhost:8081/certificate"), any(), eq(String.class)))
                .thenReturn(ResponseEntity.ok("saved"));

        client.deliverCertificate("-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n");
    }

    @Test
    void deliverCertificate_nonSuccessStatus_throwsRuntimeException() {
        when(restTemplate.postForEntity(eq("http://localhost:8081/certificate"), any(), eq(String.class)))
                .thenReturn(ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("error"));

        assertThatThrownBy(() -> client.deliverCertificate("CERT_PEM"))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to deliver certificate");
    }
}
