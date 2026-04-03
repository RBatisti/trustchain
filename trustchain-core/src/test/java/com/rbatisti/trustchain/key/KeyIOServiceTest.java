package com.rbatisti.trustchain.key;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


public class KeyIOServiceTest {
    @BeforeAll
    public static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @TempDir
    private Path tempDir;

    @Test
    public void testSaveAndReadPrivateKey() throws Exception {
        KeyPair keyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        Path filePath = tempDir.resolve("private.pem");

        assertThat(filePath).doesNotExist();
        KeyIOService.save(keyPair.getPrivate(), filePath.toString());
        assertThat(filePath).exists();

        PrivateKey recovered = KeyIOService.readPrivateKey(filePath.toString());

        assertThat(recovered.getEncoded()).isEqualTo(keyPair.getPrivate().getEncoded());
    }

    @Test
    public void testSaveAndReadPublicKey() throws Exception {
        KeyPair keyPair = KeyPairGeneratorService.generate(Constants.USER_KEY_SIZE);
        Path filePath = tempDir.resolve("public.pem");

        assertThat(filePath).doesNotExist();
        KeyIOService.save(keyPair.getPublic(), filePath.toString());
        assertThat(filePath).exists();

        PublicKey recovered = KeyIOService.readPublicKey(filePath.toString());

        assertThat(recovered.getEncoded()).isEqualTo(keyPair.getPublic().getEncoded());
    }

    @Test
    public void testSaveUnsupportedKeyTypeThrowsException() {
        Key fakeKey = new Key() {
            public String getAlgorithm() { return "FAKE"; }
            public String getFormat() { return null; }
            public byte[] getEncoded() { return new byte[0]; }
        };

        String path = tempDir.resolve("fake.pem").toString();

        assertThatThrownBy(() -> KeyIOService.save(fakeKey, path))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not supported");
    }
}
