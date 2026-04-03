package com.rbatisti.trustchain.root.orchestration;

import com.rbatisti.trustchain.root.client.CertificatePublisherClient;
import com.rbatisti.trustchain.root.client.IntermediaryCAClient;
import com.rbatisti.trustchain.root.service.RootCACryptoService;
import com.rbatisti.trustchain.root.service.RootCACryptoService.SignedCert;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ApplicationContext;
import org.springframework.stereotype.Component;

@Component
public class PKIOrchestrator implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(PKIOrchestrator.class);

    private final RootCACryptoService cryptoService;
    private final IntermediaryCAClient intermediaryClient;
    private final CertificatePublisherClient repositoryClient;
    private final ApplicationContext applicationContext;

    public PKIOrchestrator(RootCACryptoService cryptoService,
                           IntermediaryCAClient intermediaryClient,
                           CertificatePublisherClient repositoryClient,
                           ApplicationContext applicationContext) {
        this.cryptoService = cryptoService;
        this.intermediaryClient = intermediaryClient;
        this.repositoryClient = repositoryClient;
        this.applicationContext = applicationContext;
    }

    protected void shutdown(int exitCode) {
        System.exit(exitCode);
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        log.info("=== ROOT CA ORCHESTRATION STARTED ===");

        try {
            log.info("[1/7] Initializing Root CA (keys, certificate, keystore)...");
            boolean freshStart = cryptoService.initialize();

            if (!freshStart) {
                log.info("=== ROOT CA REUSING EXISTING CREDENTIALS — BOOTSTRAP SKIPPED ===");
                return;
            }

            log.info("[2/7] Publishing Root CA certificate to Repository...");
            repositoryClient.publishCertificate(
                    cryptoService.getRootCertificate(),
                    cryptoService.getRootCertificatePem());

            log.info("[3/7] Waiting for Intermediary CA to become ready...");
            intermediaryClient.waitForIntermediaryCA(20, 3_000);

            log.info("[4/7] Fetching CSR from Intermediary CA...");
            String csrPem = intermediaryClient.fetchCsr();

            log.info("[5/7] Signing Intermediary CA certificate...");
            SignedCert signed = cryptoService.signCsr(csrPem);

            log.info("[6/7] Publishing Intermediary CA certificate to Repository...");
            repositoryClient.publishCertificate(signed.certificate(), signed.pem());

            log.info("[7/7] Delivering signed certificate to Intermediary CA...");
            intermediaryClient.deliverCertificate(signed.pem());

            log.info("=== PKI BOOTSTRAP COMPLETE ===");

        } catch (Exception e) {
            log.error("PKI orchestration failed: {}", e.getMessage(), e);
        } finally {
            log.info("Root CA shutting down (by design)...");
            int exitCode = SpringApplication.exit(applicationContext, () -> 0);
            shutdown(exitCode);
        }
    }
}
