package com.rbatisti.trustchain.hash;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;

public class HashServiceTest {

    // SHA-256 of "test content"
    private static final String EXPECTED_SHA256_OF_TEST_CONTENT =
            "6ae8a75555209fd6c44157c0aed8016e763ff435a19cf186f76863140143ff72";

    @Test
    public void testHexHashMatchesKnownValue() throws NoSuchAlgorithmException {
        HashService hashService = new HashService("SHA-256");
        byte[] content = "test content".getBytes(StandardCharsets.UTF_8);

        String hash = hashService.hexHash(content);

        assertThat(hash).isEqualTo(EXPECTED_SHA256_OF_TEST_CONTENT);
    }

    @Test
    public void testDifferentContentProducesDifferentHash() throws NoSuchAlgorithmException {
        HashService hashService = new HashService("SHA-256");

        String hash1 = hashService.hexHash("abc".getBytes(StandardCharsets.UTF_8));
        String hash2 = hashService.hexHash("xyz".getBytes(StandardCharsets.UTF_8));

        assertThat(hash1).isNotEqualTo(hash2);
    }

    @Test
    public void testInvalidAlgorithmThrowsException() {
        HashService hashService = new HashService("INVALID");

        assertThatThrownBy(() -> hashService.hexHash("test".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(NoSuchAlgorithmException.class);
    }
}
