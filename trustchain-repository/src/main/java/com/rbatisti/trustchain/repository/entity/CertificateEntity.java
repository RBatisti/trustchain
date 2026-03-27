package com.rbatisti.trustchain.repository.entity;

import jakarta.persistence.*;
import lombok.Data;

import java.time.Instant;

@Data
@Entity
@Table(name = "certificates")
public class CertificateEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "serial_number", unique = true, nullable = false, length = 64)
    private String serialNumber;

    @Column(name = "subject_dn", nullable = false, length = 255)
    private String subjectDn;

    @Column(name = "issuer_dn", nullable = false, length = 255)
    private String issuerDn;

    @Column(name = "not_before", nullable = false)
    private Instant notBefore;

    @Column(name = "not_after", nullable = false)
    private Instant notAfter;

    @Column(name = "pem_data", columnDefinition = "TEXT", nullable = false)
    private String pemData;
}
