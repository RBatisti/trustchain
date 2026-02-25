package com.rbatisti.trustchain.signature;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

import java.io.IOException;
import java.io.OutputStream;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.*;

public class SignatureService {

    private final X509Certificate certificate;
    private final PrivateKey privateKey;


    public SignatureService(X509Certificate certificate, PrivateKey privateKey) {
        this.certificate = Objects.requireNonNull(certificate, "certificate not can be null");
        this.privateKey = Objects.requireNonNull(privateKey, "privateKey not can be null");
    }

    public CMSSignedData sign(String path)  {
        try {
            CMSTypedData dataToSign = prepareData(path);
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();

            generator.addSignerInfoGenerator(prepareSignerInfo());

            generator.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));

            return generator.generate(dataToSign, true);

        } catch (OperatorCreationException | CertificateEncodingException | CMSException e) {
            throw new RuntimeException(e);
        }
    }


    private CMSTypedData prepareData(String path) {
        try {
            byte[] content = CryptoUtils.readFile(path);
            return new CMSProcessableByteArray(content);

        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private SignerInfoGenerator prepareSignerInfo() throws OperatorCreationException, CertificateEncodingException {

        ContentSigner content = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM).build(this.privateKey);

        return new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().build())
                .build(content, (X509Certificate) this.certificate);
    }

    public void writeSignature(OutputStream outputStream, CMSSignedData signedData) throws IOException {
        outputStream.write(signedData.getEncoded());
    }
}
