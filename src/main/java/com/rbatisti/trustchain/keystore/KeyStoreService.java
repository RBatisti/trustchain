package com.rbatisti.trustchain.keystore;

import com.rbatisti.trustchain.Constants;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Enumeration;

/**
 * Service for managing and extracting cryptographic keys and certificates
 * from a KeyStore repository.
 */
public class KeyStoreService {

    private final KeyStore keyStore;
    private char[] password;
    private String alias;

    /**
     * Default constructor.
     */
    public KeyStoreService() throws KeyStoreException {
        this.keyStore = KeyStore.getInstance(Constants.REPOSITORY_FORMAT);
    }

    /**
     * Initializes the KeyStore instance and securely stores a clone of the provided password.
     * @param password The password used to unlock the KeyStore and its entries.     */
    public KeyStoreService(char[] password) throws KeyStoreException{
        this();

        if (password != null) {
            this.password = password.clone();
        } else {
            this.password = null;
        }
    }

    /**
     * Opens and loads the KeyStore from the specified file path.
     * Automatically discovers and sets the alias if only one private key entry is found.
     *
     * @param caminhoRepositorio caminho do PKCS#12.
     */
    public void open(String path) throws KeyStoreException, IOException, NoSuchAlgorithmException, CertificateException {
        try (FileInputStream inputStream = new FileInputStream(path)) {
            this.keyStore.load(inputStream, this.password);

            if (this.alias == null) {
                Enumeration<String> aliases = this.keyStore.aliases();

                String encontrado = null;

                while (aliases.hasMoreElements()) {
                    String alias = aliases.nextElement();
                    if (this.keyStore.isKeyEntry(alias)) {
                        if (encontrado != null) {
                            throw new IllegalStateException("Duplicate alias found in the repository");
                        }
                        encontrado = alias;
                    }
                }

                this.alias = encontrado;
            }
        }
    }

    /**
     * * Helper method to retrieve the private key entry using the discovered alias and password.
     * @return The PrivateKeyEntry containing the private key and certificate.
     * @throws NoSuchAlgorithmException if the algorithm for recovering the entry cannot be found.
     * @throws UnrecoverableEntryException if the entry cannot be recovered.
     * @throws KeyStoreException if the keystore has not been initialized or the alias points to the wrong entry type.
     */
    private KeyStore.PrivateKeyEntry getPrivateEntry() throws NoSuchAlgorithmException, UnrecoverableEntryException, KeyStoreException {
        if (this.alias == null) {
            throw new RuntimeException("KeyStore has not been opened or does not contain valid keys");
        }

        KeyStore.ProtectionParameter parameter = new KeyStore.PasswordProtection(this.password);
        KeyStore.Entry entry = this.keyStore.getEntry(this.alias, parameter);

        if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
            throw new KeyStoreException("The specified alias does not point to a private key entry");
        }

        return (KeyStore.PrivateKeyEntry) entry;
    }

    /**
     * Retrieves the private key from the loaded KeyStore.
     *
     * @return The PrivateKey instance.
     * @throws NoSuchAlgorithmException if the algorithm for recovering the key cannot be found.
     * @throws UnrecoverableEntryException if the key cannot be recovered.
     * @throws KeyStoreException if the keystore has not been initialized.
     */
    public PrivateKey getKey() throws NoSuchAlgorithmException, UnrecoverableEntryException, KeyStoreException {
        return getPrivateEntry().getPrivateKey();
    }

    /**
     * Retrieves the X.509 certificate associated with the private key in the KeyStore.
     *
     * @return The X509Certificate instance.
     * @throws NoSuchAlgorithmException if the algorithm for recovering the entry cannot be found.
     * @throws UnrecoverableEntryException if the entry cannot be recovered.
     * @throws KeyStoreException if the keystore has not been initialized.
     */
    public X509Certificate getCertificate() throws NoSuchAlgorithmException, UnrecoverableEntryException, KeyStoreException {
        return (X509Certificate) getPrivateEntry().getCertificate();
    }

    /**
     * Securely clears the password from memory by overwriting the character array with null characters.
     * This should be called as soon as the password is no longer needed.
     */
    public void clearPassword() {
        if (this.password != null) {
            Arrays.fill(this.password, '\0');
            this.password = null;
        }
    }
}
