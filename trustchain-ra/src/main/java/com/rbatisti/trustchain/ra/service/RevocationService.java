package com.rbatisti.trustchain.ra.service;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.certificate.CertificateUtils;
import com.rbatisti.trustchain.ra.client.RepositoryClient;
import com.rbatisti.trustchain.ra.dto.ChallengeResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RevocationService {

    private static final Logger log = LoggerFactory.getLogger(RevocationService.class);
    private static final int CHALLENGE_TTL_MINUTES = 5;

    private final RepositoryClient repositoryClient;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, ChallengeEntry> pendingChallenges = new ConcurrentHashMap<>();

    private record ChallengeEntry(String challenge, Instant expiresAt) {
        boolean isExpired() {
            return Instant.now().isAfter(expiresAt);
        }
    }

    public RevocationService(RepositoryClient repositoryClient) {
        this.repositoryClient = repositoryClient;
    }

    /**
     * Generates a random challenge for the given certificate serial number.
     * Requires the certificate to exist and be ACTIVE in the repository.
     *
     * @return ChallengeResponse with the nonce and expiration time.
     * @throws IllegalArgumentException if the certificate is not found or already revoked.
     */
    public ChallengeResponse requestChallenge(String serialNumber) {
        String pemData = repositoryClient.getActiveCertificatePem(serialNumber)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate not found or not active: " + serialNumber));

        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        String challenge = HexFormat.of().formatHex(bytes);

        Instant expiresAt = Instant.now().plus(CHALLENGE_TTL_MINUTES, ChronoUnit.MINUTES);
        pendingChallenges.put(serialNumber, new ChallengeEntry(challenge, expiresAt));

        log.info("Challenge issued for serial: {}", serialNumber);
        return new ChallengeResponse(serialNumber, challenge, expiresAt);
    }

    /**
     * Verifies the signed challenge and, if valid, revokes the certificate.
     *
     * <p>The user must sign the challenge string (UTF-8 bytes) using SHA256withECDSA
     * and encode the DER signature as Base64.
     *
     * <p>Example with OpenSSL:
     * <pre>
     *   echo -n "&lt;challenge&gt;" | openssl dgst -sha256 -sign private.pem | base64
     * </pre>
     *
     * @throws IllegalArgumentException if the challenge is missing, expired, or the signature is invalid.
     */
    public void confirmRevocation(String serialNumber, String challenge, String signatureBase64) throws Exception {
        ChallengeEntry entry = pendingChallenges.get(serialNumber);

        if (entry == null || entry.isExpired()) {
            throw new IllegalArgumentException("Challenge not found or expired for serial: " + serialNumber);
        }
        if (!entry.challenge().equals(challenge)) {
            throw new IllegalArgumentException("Challenge mismatch for serial: " + serialNumber);
        }

        String pemData = repositoryClient.getActiveCertificatePem(serialNumber)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate not found or not active: " + serialNumber));

        X509Certificate cert = CertificateUtils.parsePem(pemData);

        byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
        byte[] challengeBytes = challenge.getBytes(StandardCharsets.UTF_8);

        Signature sig = Signature.getInstance(Constants.SIGNATURE_ALGORITHM);
        sig.initVerify(cert.getPublicKey());
        sig.update(challengeBytes);

        if (!sig.verify(signatureBytes)) {
            log.warn("Invalid revocation signature for serial: {}", serialNumber);
            throw new IllegalArgumentException("Signature verification failed");
        }

        pendingChallenges.remove(serialNumber);
        repositoryClient.revokeCertificate(serialNumber);
        log.info("Certificate revoked by owner. Serial: {}", serialNumber);
    }

}
