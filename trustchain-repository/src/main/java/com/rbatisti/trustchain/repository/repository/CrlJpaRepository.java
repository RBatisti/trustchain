package com.rbatisti.trustchain.repository.repository;

import com.rbatisti.trustchain.repository.entity.CrlEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface CrlJpaRepository extends JpaRepository<CrlEntity, Long> {

    Optional<CrlEntity> findByIssuerDn(String issuerDn);
}
