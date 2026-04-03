package com.rbatisti.trustchain.ra.dto;

import java.time.Instant;

public class ChallengeResponse {
    private String serialNumber;
    private String challenge;
    private Instant expiresAt;

    public ChallengeResponse(String serialNumber, String challenge, Instant expiresAt) {
        this.serialNumber = serialNumber;
        this.challenge = challenge;
        this.expiresAt = expiresAt;
    }

    public String getSerialNumber() { return serialNumber; }
    public String getChallenge() { return challenge; }
    public Instant getExpiresAt() { return expiresAt; }
}
