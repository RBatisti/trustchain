package com.rbatisti.trustchain.controller;

import com.rbatisti.trustchain.certificate.CertificateProfile;
import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.client.CertificatePublisherClient;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.service.CryptoService;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class SigningControllerTest {

    @Mock private CryptoService cryptoService;
    @Mock private CsrService csrService;
    @Mock private CertificateService certificateService;
    @Mock private CertificatePublisherClient repositoryClient;

    @InjectMocks
    private SigningController signingController;

    @Test
    void shouldRejectWhenNotBootstrapped() {
        when(cryptoService.getCertificate()).thenReturn(null);

        ResponseEntity<String> response = signingController.signCsr("FAKE_PEM");

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE.value(), response.getStatusCodeValue());
        assertEquals("Intermediary CA not yet bootstrapped", response.getBody());
    }

    @Test
    void shouldRejectInvalidSignature() throws Exception {
        when(cryptoService.getCertificate()).thenReturn(mock(X509Certificate.class));
        when(cryptoService.getKeyPair()).thenReturn(mock(KeyPair.class));

        PKCS10CertificationRequest mockCsr = mock(PKCS10CertificationRequest.class);
        when(csrService.parsePem(anyString())).thenReturn(mockCsr);
        when(csrService.verifySignature(mockCsr)).thenReturn(false);
        when(mockCsr.getSubject()).thenReturn(new X500Name("CN=Test"));

        ResponseEntity<String> response = signingController.signCsr("FAKE_PEM");

        assertEquals(HttpStatus.BAD_REQUEST.value(), response.getStatusCodeValue());
        assertEquals("Invalid CSR signature", response.getBody());
    }
}