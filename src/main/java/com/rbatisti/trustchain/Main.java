package com.rbatisti.trustchain;

import com.rbatisti.trustchain.steps.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;

public class Main {
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());

        Hash.execute();
        Keys.execute();
        Certificates.execute();
        Keystore.execute();
        SetEmptyCRL.execute();
        Signature.execute();
        Validation.execute();
        Revocation.execute();
        Signature.execute();
        Validation.execute();
    }

}
