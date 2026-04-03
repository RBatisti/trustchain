package com.rbatisti.trustchain.validation;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.security.Security;

@SpringBootApplication
public class ValidationApplication {

    private static final Logger log = LoggerFactory.getLogger(ValidationApplication.class);

    public static void main(String[] args) {
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        SpringApplication.run(ValidationApplication.class, args);
        log.info("TrustChain Validation Service is RUNNING on port 8085");
    }
}
