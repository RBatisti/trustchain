package com.rbatisti.trustchain.key;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.Security;
import java.security.spec.ECGenParameterSpec;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;

public class ECParameterResolverTest {
    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    public void testResolveP256() {
        ECGenParameterSpec spec = ECParameterResolver.resolveECSpec(256);
        assertThat(spec.getName()).isEqualTo("secp256r1");
    }

    @Test
    public void testResolveP384() {
        ECGenParameterSpec spec = ECParameterResolver.resolveECSpec(384);
        assertThat(spec.getName()).isEqualTo("secp384r1");
    }

    @Test
    public void testResolveP521() {
        ECGenParameterSpec spec = ECParameterResolver.resolveECSpec(521);
        assertThat(spec.getName()).isEqualTo("secp521r1");
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 0, 128, 1024})
    public void testUnsupportedKeySizeThrowsException(int invalidSize) {
        assertThatThrownBy(() -> ECParameterResolver.resolveECSpec(invalidSize))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported EC key size: " + invalidSize);
    }
}
