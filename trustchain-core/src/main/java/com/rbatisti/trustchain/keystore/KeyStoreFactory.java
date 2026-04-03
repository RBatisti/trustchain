package com.rbatisti.trustchain.keystore;

import com.rbatisti.trustchain.Constants;

import java.io.FileOutputStream;
import java.io.IOException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/**
 * Factory utility class for generating and saving KeyStore repositories.
 */
public class KeyStoreFactory {

    /**
     * Generates and saves a KeyStore file containing a private key and its associated certificate chain.
     *
     * @param privateKey  The private key to be stored in the KeyStore.
     * @param certificate The X.509 certificate associated with the private key.
     * @param path    The file system path where the KeyStore will be saved.
     * @param alias       The alias under which the key entry will be stored.
     * @param password    The password used to protect the private key and the KeyStore file.
     * @throws KeyStoreException        If the KeyStore cannot be instantiated or the entry cannot be set.
     * @throws CertificateException     If there is an issue loading or storing the certificates.
     * @throws NoSuchAlgorithmException If the algorithm to check the integrity of the KeyStore cannot be found.
     * @throws IOException              If there is an I/O error when saving the KeyStore file.
     */
    public static void generatePkcs12(
            PrivateKey privateKey,
            X509Certificate certificate,
            String path,
            String alias,
            char[] password
    ) throws KeyStoreException, CertificateException, NoSuchAlgorithmException, IOException {

        KeyStore keyStore = KeyStore.getInstance(Constants.REPOSITORY_FORMAT);
        keyStore.load(null, null);

        X509Certificate[] certificateChain = new X509Certificate[]{certificate};

        keyStore.setKeyEntry(alias, privateKey, password, certificateChain);

        try (FileOutputStream fos = new FileOutputStream(path)) {
            keyStore.store(fos, password);
        }
    }
}
