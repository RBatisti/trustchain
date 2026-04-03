package com.rbatisti.trustchain.repository.repository;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import com.rbatisti.trustchain.repository.entity.CertificateStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import org.springframework.data.jpa.repository.Modifying;

import java.util.List;
import java.util.Optional;

@Repository
public interface CertificateJpaRepository extends JpaRepository<CertificateEntity, Long> {

    Optional<CertificateEntity> findBySerialNumber(String serialNumber);

    Optional<CertificateEntity> findBySubjectDnAndStatus(String subjectDn, CertificateStatus status);

    Optional<CertificateEntity> findByPublicKeyHash(String publicKeyHash);

    // To get revoked certificates
    @Query("SELECT c FROM CertificateEntity c WHERE c.issuerDn = ?1 AND c.status = 'REVOKED'")
    List<CertificateEntity> findRevokedByIssuerDn(String issuerDn);
}
