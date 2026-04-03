package com.rbatisti.trustchain.root.config;

import com.rbatisti.trustchain.certificate.CertificateService;
import com.rbatisti.trustchain.root.client.CertificatePublisherClient;
import com.rbatisti.trustchain.root.client.IntermediaryCAClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

@Configuration
public class RootCAConfig {

    @Bean
    public RestTemplate restTemplate() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(5_000);
        factory.setReadTimeout(10_000);
        return new RestTemplate(factory);
    }

    @Bean
    public CertificateService certificateService() {
        return new CertificateService();
    }

    @Bean
    public IntermediaryCAClient intermediaryCAClient(RestTemplate restTemplate) {
        return new IntermediaryCAClient(restTemplate);
    }

    @Bean
    public CertificatePublisherClient repositoryClient(
            @Value("${trustchain.repository.url}") String repositoryUrl,
            RestTemplate restTemplate) {
        return new CertificatePublisherClient(repositoryUrl, restTemplate);
    }
}
