package com.rbatisti.trustchain.repository.service;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import com.rbatisti.trustchain.repository.entity.CertificateStatus;
import com.rbatisti.trustchain.repository.entity.CrlEntity;
import com.rbatisti.trustchain.repository.repository.CertificateJpaRepository;
import com.rbatisti.trustchain.repository.repository.CrlJpaRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class RepositoryManagerService {

    private final CertificateJpaRepository certificateRepository;
    private final CrlJpaRepository crlRepository;

    public RepositoryManagerService(CertificateJpaRepository certificateRepository, CrlJpaRepository crlRepository) {
        this.certificateRepository = certificateRepository;
        this.crlRepository = crlRepository;
    }

    public CertificateEntity saveCertificate(CertificateEntity certificate) {
        return certificateRepository.save(certificate);
    }

    public Optional<CertificateEntity> getCertificate(String serialNumber) {
        return certificateRepository.findBySerialNumber(serialNumber);
    }

    public CrlEntity saveCrl(CrlEntity newCrl) {
        Optional<CrlEntity> existingCrlOpt = crlRepository.findByIssuerDn(newCrl.getIssuerDn());

        if (existingCrlOpt.isPresent()) {
            CrlEntity existingCrl = existingCrlOpt.get();
            existingCrl.setCrlNumber(newCrl.getCrlNumber());
            existingCrl.setThisUpdate(newCrl.getThisUpdate());
            existingCrl.setNextUpdate(newCrl.getNextUpdate());
            existingCrl.setPemData(newCrl.getPemData());

            return crlRepository.save(existingCrl);
        } else {
            return crlRepository.save(newCrl);
        }
    }

    public Optional<CertificateEntity> revokeCertificate(String serialNumber, String reason) {
        Optional<CertificateEntity> certOpt = certificateRepository.findBySerialNumber(serialNumber);

        if (certOpt.isPresent()) {
            CertificateEntity cert = certOpt.get();
            cert.setStatus(CertificateStatus.REVOKED);
            cert.setRevocationDate(Instant.now());
            cert.setRevocationReason(reason);

            return Optional.of(certificateRepository.save(cert));
        }
        return Optional.empty();
    }

    public List<CertificateEntity> getRevokedCertificatesByIssuer(String issuerDn) {
        return certificateRepository.findRevokedByIssuerDn(issuerDn);
    }

    public Optional<CrlEntity> getLatestCrl(String issuerDn) {
        return crlRepository.findByIssuerDn(issuerDn);
    }
}
