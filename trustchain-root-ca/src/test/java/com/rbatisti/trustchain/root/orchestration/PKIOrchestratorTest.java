package com.rbatisti.trustchain.root.orchestration;

import com.rbatisti.trustchain.root.client.CertificatePublisherClient;
import com.rbatisti.trustchain.root.client.IntermediaryCAClient;
import com.rbatisti.trustchain.root.service.RootCACryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.ApplicationArguments;
import org.springframework.context.ApplicationContext;

import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PKIOrchestratorTest {

    @Mock RootCACryptoService cryptoService;
    @Mock IntermediaryCAClient intermediaryClient;
    @Mock CertificatePublisherClient repositoryClient;
    @Mock ApplicationContext applicationContext;
    @Mock ApplicationArguments args;
    @Mock X509Certificate rootCert;

    private PKIOrchestrator orchestrator;
    private int capturedExitCode;

    @BeforeEach
    void setUp() {
        orchestrator = new PKIOrchestrator(cryptoService, intermediaryClient, repositoryClient, applicationContext) {
            @Override
            protected void shutdown(int exitCode) {
                capturedExitCode = exitCode;
            }
        };
    }

    @Test
    void run_freshStart_publishesRootCertAndBootstrapsIntermediary() throws Exception {
        when(cryptoService.initialize()).thenReturn(true);
        when(cryptoService.getRootCertificate()).thenReturn(rootCert);
        when(cryptoService.getRootCertificatePem()).thenReturn("ROOT_PEM");
        when(intermediaryClient.fetchCsr()).thenReturn("CSR_PEM");
        RootCACryptoService.SignedCert signed = mock(RootCACryptoService.SignedCert.class);
        when(signed.certificate()).thenReturn(rootCert);
        when(signed.pem()).thenReturn("SIGNED_PEM");
        when(cryptoService.signCsr("CSR_PEM")).thenReturn(signed);

        orchestrator.run(args);

        InOrder order = inOrder(cryptoService, repositoryClient, intermediaryClient);
        order.verify(cryptoService).initialize();
        order.verify(repositoryClient).publishCertificate(rootCert, "ROOT_PEM");
        order.verify(intermediaryClient).waitForIntermediaryCA(anyInt(), anyLong());
        order.verify(intermediaryClient).fetchCsr();
        order.verify(cryptoService).signCsr("CSR_PEM");
        order.verify(repositoryClient).publishCertificate(rootCert, "SIGNED_PEM");
        order.verify(intermediaryClient).deliverCertificate("SIGNED_PEM");
    }

    @Test
    void run_restart_skipsBootstrapEntirely() throws Exception {
        when(cryptoService.initialize()).thenReturn(false);

        orchestrator.run(args);

        verify(cryptoService).initialize();
        verifyNoInteractions(intermediaryClient);
        verifyNoInteractions(repositoryClient);
    }

    @Test
    void run_alwaysCallsShutdown_evenOnException() throws Exception {
        when(cryptoService.initialize()).thenThrow(new RuntimeException("disk failure"));

        orchestrator.run(args);

        assertThat(capturedExitCode).isEqualTo(0);
    }

    @Test
    void run_freshStart_alwaysCallsShutdown() throws Exception {
        when(cryptoService.initialize()).thenReturn(true);
        when(cryptoService.getRootCertificate()).thenReturn(rootCert);
        when(cryptoService.getRootCertificatePem()).thenReturn("ROOT_PEM");
        when(intermediaryClient.fetchCsr()).thenReturn("CSR_PEM");
        RootCACryptoService.SignedCert signed = mock(RootCACryptoService.SignedCert.class);
        when(signed.certificate()).thenReturn(rootCert);
        when(signed.pem()).thenReturn("SIGNED_PEM");
        when(cryptoService.signCsr("CSR_PEM")).thenReturn(signed);

        orchestrator.run(args);

        assertThat(capturedExitCode).isEqualTo(0);
    }

    @Test
    void run_errorDuringCsrSign_stillDeliversNothingAndShutdown() throws Exception {
        when(cryptoService.initialize()).thenReturn(true);
        when(cryptoService.getRootCertificate()).thenReturn(rootCert);
        when(cryptoService.getRootCertificatePem()).thenReturn("ROOT_PEM");
        when(intermediaryClient.fetchCsr()).thenReturn("CSR_PEM");
        when(cryptoService.signCsr(any())).thenThrow(new RuntimeException("signing failed"));

        orchestrator.run(args);

        verify(intermediaryClient, never()).deliverCertificate(any());
        assertThat(capturedExitCode).isEqualTo(0);
    }
}
