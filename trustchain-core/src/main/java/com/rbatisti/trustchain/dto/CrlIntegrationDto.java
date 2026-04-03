package com.rbatisti.trustchain.dto;

import java.time.Instant;

public class CrlIntegrationDto {

    public static class RevokedCertificateResponse {
        public String serialNumber;
        public Instant revocationDate;
        public int revocationReason;
    }

    public static class CrlPublishRequest {
        public String issuerDn;
        public Long crlNumber;
        public Instant thisUpdate;
        public Instant nextUpdate;
        public String pemData;

        public CrlPublishRequest(String issuerDn, Long crlNumber, Instant thisUpdate,
                                 Instant nextUpdate, String pemData) {
            this.issuerDn = issuerDn;
            this.crlNumber = crlNumber;
            this.thisUpdate = thisUpdate;
            this.nextUpdate = nextUpdate;
            this.pemData = pemData;
        }
    }
}
