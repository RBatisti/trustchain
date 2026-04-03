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

    @Column(name = "subject_dn", nullable = false)
    private String subjectDn;

    @Column(name = "issuer_dn", nullable = false)
    private String issuerDn;

    @Column(name = "not_before", nullable = false)
    private Instant notBefore;

    @Column(name = "not_after", nullable = false)
    private Instant notAfter;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private CertificateStatus status = CertificateStatus.ACTIVE;

    @Column(name = "revocation_date")
    private Instant revocationDate;

    @Column(name = "revocation_reason")
    private Integer revocationReason;

    @Column(name = "pem_data", columnDefinition = "TEXT", nullable = false)
    private String pemData;

    @Column(name = "public_key_hash", length = 64)
    private String publicKeyHash;

    public boolean isExpired() {
        return Instant.now().isAfter(this.notAfter);
    }

    public boolean isValid() {
        return this.status == CertificateStatus.ACTIVE
                && !isExpired()
                && Instant.now().isAfter(this.notBefore);
    }
}
