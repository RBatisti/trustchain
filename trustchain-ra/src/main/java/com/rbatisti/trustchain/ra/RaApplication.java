package com.rbatisti.trustchain.ra;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.security.Security;

@SpringBootApplication
public class RaApplication {

    private static final Logger log = LoggerFactory.getLogger(RaApplication.class);

    public static void main(String[] args) {
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        SpringApplication.run(RaApplication.class, args);
        log.info("TrustChain Registration Authority is RUNNING on port 8084");
    }
}
