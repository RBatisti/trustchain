package com.rbatisti.trustchain.config;

import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.client.CertificatePublisherClient;
import com.rbatisti.trustchain.crs.CsrService;
import com.rbatisti.trustchain.keystore.KeyStoreService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

import java.security.KeyStoreException;

@Configuration
public class CoreConfig {

    @Bean
    public RestTemplate restTemplate() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(5_000);
        factory.setReadTimeout(10_000);
        return new RestTemplate(factory);
    }

    @Bean
    public CsrService csrService() {
        return new CsrService();
    }

    @Bean
    public CertificateService certificateService() {
        return new CertificateService();
    }

    @Bean
    public KeyStoreService keyStoreService() throws KeyStoreException {
        return new KeyStoreService();
    }

    @Bean
    public CertificatePublisherClient repositoryClient(
            @Value("${trustchain.repository.url}") String repositoryUrl,
            RestTemplate restTemplate) {
        return new CertificatePublisherClient(repositoryUrl, restTemplate);
    }
}
