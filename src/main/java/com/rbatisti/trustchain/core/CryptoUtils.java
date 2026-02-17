package com.rbatisti.trustchain.core;

import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.file.Files;
import java.nio.file.Path;

public class CryptoUtils {
    public static void saveFile(byte[] content, String path) throws IOException {
        Files.write(Path.of(path), content);
    }

    public static void saveFile(String descricao, byte[] arquivo, String caminhoArquivo) throws IOException {

        PemObject arquivoPEM = new PemObject(descricao, arquivo);

        try (PemWriter escritorPEM = new PemWriter(
                new OutputStreamWriter(new FileOutputStream(caminhoArquivo)))) {

            escritorPEM.writeObject(arquivoPEM);
        }

    }


    public static byte[] readFile(String path) {
        if (path.endsWith(".pem")) {
            try (FileReader keyReader = new FileReader(path);
                 PemReader pemReader = new PemReader(keyReader)) {

                return pemReader.readPemObject().getContent();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }

        } else {
            try {
                return Files.readAllBytes(Path.of(path));
            } catch (IOException e) {
                throw new RuntimeException("Erro ao ler o arquivo: " + path, e);
            }
        }
    }
}
