package com.rbatisti.trustchain;

import java.math.BigInteger;

public class Constants {
    public static final String HASH_ALGORITHM = "SHA-256";
    public static final String KEY_ALGORITHM = "EC";
    public static final String SIGNATURE_ALGORITHM = "SHA256withECDSA";

    public static final String CERTIFICATE_FORMAT = "X.509";
    public static final String REPOSITORY_FORMAT = "PKCS12";

    public static final int USER_KEY_SIZE = 256;
    public static final int INTERMEDIARY_KEY_SIZE = 384;
    public static final int ROOT_KEY_SIZE = 521;

    public static final int CERTIFICATE_VALIDITY = 365;
    public static final int CRL_VALIDITY = 7;

    public static final String ARTIFACTS_PATH =
            "src/main/resources/artifacts/";

    public static final String TEXT_PATH =
            ARTIFACTS_PATH + "texts/text.txt";
    public static final String HASH_PATH =
            ARTIFACTS_PATH + "hashes/hash_text.hex";

    public static final String USER_PUBLIC_KEY_PATH =
            ARTIFACTS_PATH + "keys/user_public_key.pem";
    public static final String USER_PRIVATE_KEY_PATH =
            ARTIFACTS_PATH + "keys/user_private_key.pem";

    public static final String INTERMEDIARY_PUBLIC_KEY_PATH =
            ARTIFACTS_PATH + "keys/intermediary_public_key.pem";
    public static final String INTERMEDIARY_PRIVATE_KEY_PATH =
            ARTIFACTS_PATH + "keys/intermediary_private_key.pem";

    public static final String ROOT_PUBLIC_KEY_PATH =
            ARTIFACTS_PATH + "keys/root_public_key.pem";
    public static final String ROOT_PRIVATE_KEY_PATH =
            ARTIFACTS_PATH + "keys/root_private_key.pem";

    public static final String USER_CERTIFICATE_PATH =
            ARTIFACTS_PATH + "certificates/user_certificate.pem";
    public static final String INTERMEDIARY_CERTIFICATE_PATH =
            ARTIFACTS_PATH + "certificates/intermediary_certificate.pem";
    public static final String ROOT_CERTIFICATE_PATH =
            ARTIFACTS_PATH + "certificates/root_certificate.pem";

    public static final String USER_PKCS12_PATH =
            ARTIFACTS_PATH + "keystore/user_repository.p12";
    public static final String INTERMEDIARY_PKCS12_PATH =
            ARTIFACTS_PATH + "keystore/intermediary_repository.p12";
    public static final String ROOT_PKCS12_PATH =
            ARTIFACTS_PATH + "keystore/root_repository.p12";

    public static final String SIGNATURE_PATH =
            ARTIFACTS_PATH + "signatures/signature.der";

    public static final String CRL_PATH =
            ARTIFACTS_PATH + "crl/crl.pem";

    public static final BigInteger ROOT_SERIAL_NUMBER = BigInteger.valueOf(1);
    public static final BigInteger INTERMEDIARY_SERIAL_NUMBER = BigInteger.valueOf(2);
    public static final BigInteger USER_SERIAL_NUMBER = BigInteger.valueOf(1234);

    public static final String ROOT_ALIAS = "ROOT-CA";
    public static final String INTERMEDIARY_ALIAS = "INTERMEDIARY-CA";
    public static final String USER_ALIAS = "USER-01";

    public static final String ROOT_NAME = "CN=" + ROOT_ALIAS;
    public static final String INTERMEDIARY_NAME = "CN=" + INTERMEDIARY_ALIAS;
    public static final String USER_NAME = "CN=" + USER_ALIAS;

    public static final char[] ROOT_PASSWORD =
            String.valueOf(ROOT_SERIAL_NUMBER).toCharArray();

    public static final char[] INTERMEDIARY_PASSWORD =
            String.valueOf(INTERMEDIARY_SERIAL_NUMBER).toCharArray();

    public static final char[] USER_PASSWORD =
            String.valueOf(USER_SERIAL_NUMBER).toCharArray();

}

