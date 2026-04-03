package com.rbatisti.trustchain.repository.service;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import com.rbatisti.trustchain.repository.entity.CertificateStatus;
import com.rbatisti.trustchain.repository.entity.CrlEntity;
import com.rbatisti.trustchain.repository.repository.CertificateJpaRepository;
import com.rbatisti.trustchain.repository.repository.CrlJpaRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class RepositoryManagerService {

    private final CertificateJpaRepository certificateRepository;
    private final CrlJpaRepository crlRepository;

    public RepositoryManagerService(CertificateJpaRepository certificateRepository,
                                    CrlJpaRepository crlRepository) {
        this.certificateRepository = certificateRepository;
        this.crlRepository = crlRepository;
    }

    @Transactional
    public CertificateEntity saveCertificate(CertificateEntity certificate) {
        Optional<CertificateEntity> existing = certificateRepository.findBySerialNumber(certificate.getSerialNumber());
        if (existing.isPresent()) {
            return existing.get();
        }

        return certificateRepository.save(certificate);
    }

    @Transactional(readOnly = true)
    public Optional<CertificateEntity> getCertificate(String serialNumber) {
        return certificateRepository.findBySerialNumber(serialNumber);
    }

    @Transactional
    public CrlEntity saveCrl(CrlEntity newCrl) {
        return crlRepository.findByIssuerDn(newCrl.getIssuerDn())
                .map(existing -> {
                    existing.setCrlNumber(newCrl.getCrlNumber());
                    existing.setThisUpdate(newCrl.getThisUpdate());
                    existing.setNextUpdate(newCrl.getNextUpdate());
                    existing.setPemData(newCrl.getPemData());
                    return crlRepository.save(existing);
                })
                .orElseGet(() -> crlRepository.save(newCrl));
    }

    @Transactional
    public Optional<CertificateEntity> revokeCertificate(String serialNumber, Integer reason) {
        return certificateRepository.findBySerialNumber(serialNumber)
                .map(cert -> {
                    cert.setStatus(CertificateStatus.REVOKED);
                    cert.setRevocationDate(Instant.now());
                    cert.setRevocationReason(reason);
                    return certificateRepository.save(cert);
                });
    }

    @Transactional(readOnly = true)
    public Optional<CertificateEntity> getActiveCertificateBySubjectDn(String subjectDn) {
        return certificateRepository.findBySubjectDnAndStatus(subjectDn, CertificateStatus.ACTIVE);
    }

    @Transactional(readOnly = true)
    public boolean hasPublicKey(String publicKeyHash) {
        return certificateRepository.findByPublicKeyHash(publicKeyHash).isPresent();
    }

    @Transactional(readOnly = true)
    public List<CertificateEntity> getRevokedCertificatesByIssuer(String issuerDn) {
        return certificateRepository.findRevokedByIssuerDn(issuerDn);
    }

    @Transactional(readOnly = true)
    public Optional<CrlEntity> getLatestCrl(String issuerDn) {
        return crlRepository.findByIssuerDn(issuerDn);
    }
}
