package com.rbatisti.trustchain.validation.controller;

import com.rbatisti.trustchain.validation.dto.ValidationResponse;
import com.rbatisti.trustchain.validation.service.SignatureVerificationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/validation")
public class ValidationController {

    private static final Logger log = LoggerFactory.getLogger(ValidationController.class);

    private final SignatureVerificationService verificationService;

    public ValidationController(SignatureVerificationService verificationService) {
        this.verificationService = verificationService;
    }

    /**
     * Verifies an attached CMS signature file (.p7s).
     *
     * <p>The file must be a CMS SignedData structure with the original content
     * encapsulated (attached signature). The signer's certificate must be
     * registered in the TrustChain repository.
     *
     * <p>Example with curl:
     * <pre>
     *   curl -X POST http://localhost:8085/api/v1/validation/verify \
     *        -F "file=@signature.p7s"
     * </pre>
     *
     * @param file The CMS signature file to verify.
     * @return A JSON response with validation result and signer details.
     */
    @PostMapping(value = "/verify", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<ValidationResponse> verify(@RequestParam("file") MultipartFile file) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().build();
        }

        try {
            ValidationResponse response = verificationService.verify(file.getBytes());
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("Failed to read signature file: {}", e.getMessage(), e);
            return ResponseEntity.badRequest().build();
        }
    }
}
