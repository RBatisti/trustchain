package com.rbatisti.trustchain.repository.entity;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class RevocationRequest {
    private Integer reason;
}