package com.rbatisti.trustchain.repository.controller;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import com.rbatisti.trustchain.repository.entity.CrlEntity;
import com.rbatisti.trustchain.repository.entity.RevocationRequest;
import com.rbatisti.trustchain.repository.service.RepositoryManagerService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/repository")
public class RepositoryController {

    private final RepositoryManagerService service;

    public RepositoryController(RepositoryManagerService service) {
        this.service = service;
    }

    @PostMapping("/certificates")
    public ResponseEntity<CertificateEntity> publishCertificate(@RequestBody CertificateEntity certificate) {
        CertificateEntity saved = service.saveCertificate(certificate);
        return ResponseEntity.ok(saved);
    }

    @GetMapping("/certificates/{serialNumber}")
    public ResponseEntity<CertificateEntity> fetchCertificate(@PathVariable String serialNumber) {
        return service.getCertificate(serialNumber)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @PostMapping("/crls")
    public ResponseEntity<CrlEntity> publishCrl(@RequestBody CrlEntity crl) {
        CrlEntity saved = service.saveCrl(crl);
        return ResponseEntity.ok(saved);
    }

    @GetMapping("/crls/latest")
    public ResponseEntity<CrlEntity> fetchLatestCrl(@RequestParam String issuerDn) {
        return service.getLatestCrl(issuerDn)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @PatchMapping("/certificates/{serialNumber}/revoke")
    public ResponseEntity<CertificateEntity> flagAsRevoked(
            @PathVariable String serialNumber,
            @RequestBody RevocationRequest requestBody) {

        return service.revokeCertificate(serialNumber, requestBody.getReason())
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/certificates/revoked")
    public ResponseEntity<List<CertificateEntity>> fetchRevokedCertificates(@RequestParam String issuerDn) {
        List<CertificateEntity> revokedList = service.getRevokedCertificatesByIssuer(issuerDn);
        return ResponseEntity.ok(revokedList);
    }

    @GetMapping("/certificates/active")
    public ResponseEntity<CertificateEntity> fetchActiveCertificateBySubject(@RequestParam String subjectDn) {
        return service.getActiveCertificateBySubjectDn(subjectDn)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/certificates/pubkey")
    public ResponseEntity<Void> checkPublicKeyExists(@RequestParam String hash) {
        return service.hasPublicKey(hash)
                ? ResponseEntity.ok().build()
                : ResponseEntity.notFound().build();
    }
}
