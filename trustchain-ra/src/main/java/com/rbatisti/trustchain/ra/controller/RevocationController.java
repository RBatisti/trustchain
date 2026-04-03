package com.rbatisti.trustchain.ra.controller;

import com.rbatisti.trustchain.ra.dto.ChallengeRequest;
import com.rbatisti.trustchain.ra.dto.ChallengeResponse;
import com.rbatisti.trustchain.ra.dto.RevocationConfirmRequest;
import com.rbatisti.trustchain.ra.service.RevocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/ra/revoke")
public class RevocationController {

    private static final Logger log = LoggerFactory.getLogger(RevocationController.class);

    private final RevocationService revocationService;

    public RevocationController(RevocationService revocationService) {
        this.revocationService = revocationService;
    }

    /**
     * Step 1: request a challenge for the certificate identified by serialNumber.
     *
     * <p>Returns a random nonce that the user must sign with the private key
     * corresponding to the certificate's public key.
     *
     * <p><b>Example Usage (cURL):</b>
     * <pre>
     * curl -s -X POST http://localhost:8084/api/v1/ra/revoke/challenge \
     * -H "Content-Type: application/json" \
     * -d '{"serialNumber": "YOUR_SERIAL"}'
     * </pre>
     */
    @PostMapping("/challenge")
    public ResponseEntity<ChallengeResponse> requestChallenge(@RequestBody ChallengeRequest request) {
        try {
            ChallengeResponse response = revocationService.requestChallenge(request.getSerialNumber());
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            log.warn("Challenge request rejected: {}", e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    /**
     * Step 2: confirm the revocation by submitting the signed challenge.
     *
     * <p>Sign the challenge string (UTF-8) with SHA256withECDSA and encode as Base64,
     * then submit the signature to confirm the revocation.
     *
     * <p><b>Example Usage (OpenSSL + cURL):</b>
     * <pre>
     * # 1. Sign the challenge
     * SIG=$(echo -n "CHALLENGE_STRING" | openssl dgst -sha256 -sign private.key | base64 -w0)
     *
     * # 2. Confirm revocation
     * curl -s -X POST http://localhost:8084/api/v1/ra/revoke/confirm \
     * -H "Content-Type: application/json" \
     * -d "{\"serialNumber\": \"YOUR_SERIAL\", \"challenge\": \"CHALLENGE_STRING\", \"signature\": \"$SIG\"}"
     * </pre>
     */
    @PostMapping("/confirm")
    public ResponseEntity<String> confirmRevocation(@RequestBody RevocationConfirmRequest request) {
        try {
            revocationService.confirmRevocation(
                    request.getSerialNumber(),
                    request.getChallenge(),
                    request.getSignature()
            );
            return ResponseEntity.ok("Certificate " + request.getSerialNumber() + " successfully revoked.");
        } catch (IllegalArgumentException e) {
            log.warn("Revocation confirmation rejected: {}", e.getMessage());
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            log.error("Revocation failed unexpectedly: {}", e.getMessage(), e);
            return ResponseEntity.internalServerError().body("Revocation failed: " + e.getMessage());
        }
    }
}