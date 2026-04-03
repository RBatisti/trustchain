package com.rbatisti.trustchain.ra.dto;

import lombok.Getter;

@Getter
public class RevocationConfirmRequest {
    private String serialNumber;
    private String challenge;
    private String signature;
}
