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


    public static byte[] readFile(String path) throws IOException{
        if (path.endsWith(".pem")) {
            PemReader pemReader = new PemReader(new FileReader(path));
            return pemReader.readPemObject().getContent();

        } else {
            return Files.readAllBytes(Path.of(path));
        }
    }
}
