package com.rbatisti.trustchain.repository.controller;

import com.rbatisti.trustchain.repository.entity.CertificateEntity;
import com.rbatisti.trustchain.repository.entity.CrlEntity;
import com.rbatisti.trustchain.repository.service.RepositoryManagerService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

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
            @RequestBody Map<String, String> requestBody) {

        String reason = requestBody.getOrDefault("reason", "UNSPECIFIED");

        return service.revokeCertificate(serialNumber, reason)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/certificates/revoked")
    public ResponseEntity<List<CertificateEntity>> fetchRevokedCertificates(@RequestParam String issuerDn) {
        List<CertificateEntity> revokedList = service.getRevokedCertificatesByIssuer(issuerDn);
        return ResponseEntity.ok(revokedList);
    }
}
