package com.rbatisti.trustchain;

import com.rbatisti.trustchain.steps.keys.Certificates;
import com.rbatisti.trustchain.steps.keys.Keys;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;

public class Main {
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());

        Keys.execute();
        Certificates.execute();

    }

}
