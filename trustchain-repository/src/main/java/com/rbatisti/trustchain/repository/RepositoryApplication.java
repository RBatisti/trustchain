package com.rbatisti.trustchain.repository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RepositoryApplication {

    private static final Logger log = LoggerFactory.getLogger(RepositoryApplication.class);

    public static void main(String[] args) {
        SpringApplication.run(RepositoryApplication.class, args);
        log.info("TrustChain Repository Service is RUNNING on port 8082");
    }
}
