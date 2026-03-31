package com.rbatisti.trustchain.repository.repository;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface CertificateJpaRepository extends JpaRepository<CertificateEntity, Long> {

    Optional<CertificateEntity> findBySerialNumber(String serialNumber);
}
