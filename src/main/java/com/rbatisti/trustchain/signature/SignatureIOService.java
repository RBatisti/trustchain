package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;

public class SignatureIOService {
    public static CMSSignedData readSignature(String path) {
        byte[] content = CryptoUtils.readFile(path);
        try {
            return new CMSSignedData(content);
        } catch (CMSException e) {
            throw new RuntimeException(e);
        }
    }
}
