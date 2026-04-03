package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.utils.Utils;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

import java.io.IOException;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Objects;

/**
 * Service responsible for creating Cryptographic Message Syntax (CMS) signatures.
 */
public class SignatureService {
    private final X509Certificate certificate;
    private final PrivateKey privateKey;

    public SignatureService(X509Certificate certificate, PrivateKey privateKey) {
        this.certificate = Objects.requireNonNull(certificate, "certificate cannot be null");
        this.privateKey = Objects.requireNonNull(privateKey, "privateKey cannot be null");
    }

    /**
     * Reads a file from the given path and signs its content.
     *
     * @param path        The file path of the document to be signed.
     * @param encapsulate If true, the original content is embedded within the signature (Attached).
     * If false, only the signature is generated (Detached).
     * @return A CMSSignedData object containing the digital signature.
     * @throws OperatorCreationException    If the signer cannot be created.
     * @throws CertificateEncodingException If the certificate cannot be encoded.
     * @throws CMSException                 If an error occurs during CMS generation.
     * @throws IOException                  If the file to be signed cannot be read.
     */
    public CMSSignedData sign(String path, boolean encapsulate)
            throws OperatorCreationException, CertificateEncodingException, CMSException, IOException {

        CMSTypedData dataToSign = prepareData(path);
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();

        generator.addSignerInfoGenerator(prepareSignerInfo());
        generator.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));

        return generator.generate(dataToSign, encapsulate);
    }

    private CMSTypedData prepareData(String path) throws IOException {
        return new CMSProcessableByteArray(Utils.readFile(path));
    }

    private SignerInfoGenerator prepareSignerInfo()
            throws OperatorCreationException, CertificateEncodingException {

        ContentSigner content = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(this.privateKey);

        return new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().build())
                .build(content, this.certificate);
    }
}
