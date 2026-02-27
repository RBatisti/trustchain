package com.rbatisti.trustchain.core;

import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Utility class for cryptographic file operations.
 * Handles reading and writing raw byte arrays and PEM-encoded objects using the Bouncy Castle API.
 */
public class CryptoUtils {

    /**
     * Saves raw byte content directly to a file system path.
     *
     * @param content The raw byte array to save.
     * @param path    The destination file path.
     * @throws IOException If an I/O error occurs during the write operation.
     */
    public static void saveFile(byte[] content, String path) throws IOException {
        Files.write(Path.of(path), content);
    }

    /**
     * Encodes a byte array into a PEM format and saves it to the specified path.
     *
     * @param description The PEM object type header.
     * @param content     The raw byte contents to be Base64 encoded inside the PEM structure.
     * @param path        The destination file path.
     * @throws IOException If an I/O error occurs during the write operation.
     */
    public static void saveFile(String description, byte[] content, String path) throws IOException {

        PemObject pemObject = new PemObject(description, content);

        try (PemWriter pemWriter = new PemWriter(
                new OutputStreamWriter(new FileOutputStream(path)))) {
            pemWriter.writeObject(pemObject);
        }
    }

    /**
     * Reads file content from the file system.
     * If the file extension is ".pem", it automatically parses the PEM structure and extracts the inner byte content.
     * Otherwise, it reads the file as raw bytes.
     *
     * @param path The file path to read.
     * @return The extracted byte content (decoded from PEM if applicable, or raw bytes).
     * @throws IOException If an I/O error occurs, or if the PEM file is malformed or empty.
     */
    public static byte[] readFile(String path) throws IOException{
        if (path.endsWith(".pem")) {
            try (PemReader pemReader = new PemReader(
                    Files.newBufferedReader(Path.of(path), StandardCharsets.UTF_8))) {
                PemObject pemObject = pemReader.readPemObject();

                if (pemObject == null) {
                    throw new IOException("No valid PEM object found in file: " + path);
                }
                return pemObject.getContent();
            }
        } else {
            return Files.readAllBytes(Path.of(path));
        }
    }
}
