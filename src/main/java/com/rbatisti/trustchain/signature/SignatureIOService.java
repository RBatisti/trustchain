package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;

import java.io.IOException;

public class SignatureIOService {
    public static CMSSignedData readSignature(String path) {
        try {
            byte[] content = CryptoUtils.readFile(path);
            return new CMSSignedData(content);

        } catch (CMSException | IOException e) {
            throw new RuntimeException(e);
        }
    }
}
