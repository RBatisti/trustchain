package com.rbatisti.trustchain.repository.entity;

import jakarta.persistence.*;
import lombok.Data;

import java.time.Instant;

@Data
@Entity
@Table(name = "crls")
public class CrlEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "issuer_dn", unique = true, nullable = false)
    private String issuerDn;

    @Column(name = "crl_number", unique = true, nullable = false)
    private Long crlNumber;

    @Column(name = "this_update", nullable = false)
    private Instant thisUpdate;

    @Column(name = "next_update", nullable = false)
    private Instant nextUpdate;

    @Column(name = "pem_data", columnDefinition = "TEXT", nullable = false)
    private String pemData;
}
