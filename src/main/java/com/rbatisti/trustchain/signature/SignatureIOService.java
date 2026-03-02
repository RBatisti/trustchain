package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;

import java.io.IOException;

/**
 * Service responsible for Input/Output operations related to CMS Signatures.
 */
public class SignatureIOService {

    /**
     * Reads a CMS signature from a file system path.
     *
     * @param path The file path of the signature.
     * @return The parsed CMSSignedData object.
     * @throws IOException  If an I/O error occurs while reading the file.
     * @throws CMSException If the file content cannot be parsed into a valid CMS structure.
     */
    public static CMSSignedData readSignature(String path) throws IOException, CMSException {
        return new CMSSignedData(CryptoUtils.readFile(path));
    }

    /**
     * Saves a CMSSignedData object to a file.
     *
     * @param signature The CMS signature object to be saved.
     * @param path      The destination file path.
     * @throws IOException If an I/O error occurs during the write operation.
     */
    public static void saveSignature(CMSSignedData signature, String path) throws IOException {
        CryptoUtils.saveFile(signature.getEncoded(), path);
    }
}
