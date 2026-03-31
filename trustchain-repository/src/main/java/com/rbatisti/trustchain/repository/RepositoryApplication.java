package com.rbatisti.trustchain.repository;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RepositoryApplication {
    public static void main(String[] args) {
        SpringApplication.run(RepositoryApplication.class, args);

        System.out.println("==========================================================");
        System.out.println("### TrustChain Repository Service is RUNNING in port 8083!");
        System.out.println("==========================================================");
    }
}
