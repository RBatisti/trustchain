package com.rbatisti.trustchain.ra.controller;

import com.rbatisti.trustchain.ra.service.RaService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Entry point for end-users to submit Certificate Signing Requests.
 */
@RestController
@RequestMapping("/api/v1/ra")
public class RaController {

    private static final Logger log = LoggerFactory.getLogger(RaController.class);

    private final RaService raService;

    public RaController(RaService raService) {
        this.raService = raService;
    }

    /**
     * Accepts a PEM-encoded CSR, validates it, and returns a signed certificate.
     *
     * <p>Returns:
     * <ul>
     *   <li>200 OK — signed certificate PEM</li>
     *   <li>400 Bad Request — invalid CSR signature</li>
     *   <li>409 Conflict — active certificate already exists for this subject</li>
     *   <li>500 Internal Server Error — signing failure</li>
     * </ul>
     */
    @PostMapping(value = "/sign",
            consumes = MediaType.TEXT_PLAIN_VALUE,
            produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> sign(@RequestBody String csrPem) {
        try {
            String certPem = raService.processSigningRequest(csrPem);
            return ResponseEntity.ok(certPem);
        } catch (IllegalArgumentException e) {
            log.warn("Bad CSR request: {}", e.getMessage());
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (IllegalStateException e) {
            log.warn("Conflict: {}", e.getMessage());
            return ResponseEntity.status(409).body(e.getMessage());
        } catch (Exception e) {
            log.error("Signing failed: {}", e.getMessage(), e);
            return ResponseEntity.internalServerError().body("Signing failed: " + e.getMessage());
        }
    }
}
