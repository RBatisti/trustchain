package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPair;
import java.security.Security;

import static org.assertj.core.api.Assertions.assertThat;

public class KeyPairGeneratorServiceTest {
    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @ParameterizedTest
    @ValueSource(ints = {Constants.ROOT_KEY_SIZE, Constants.INTERMEDIARY_KEY_SIZE, Constants.USER_KEY_SIZE})
    public void testGenerateAllSupportedKeySizes(int keySize) {
        KeyPair keyPair = KeyPairGeneratorService.generate(keySize);
        assertThat(keyPair.getPrivate().getAlgorithm()).isEqualTo(Constants.KEY_ALGORITHM);
        assertThat(keyPair.getPublic().getAlgorithm()).isEqualTo(Constants.KEY_ALGORITHM);
    }

    @Test
    public void testGeneratedKeysAreUnique() {
        KeyPair keyPair1 = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        KeyPair keyPair2 = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);

        assertThat(keyPair1.getPrivate().getEncoded())
                .isNotEqualTo(keyPair2.getPrivate().getEncoded());
    }
}
