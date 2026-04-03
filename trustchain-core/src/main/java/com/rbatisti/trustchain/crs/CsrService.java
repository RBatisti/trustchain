package com.rbatisti.trustchain.crs;

import com.rbatisti.trustchain.Constants;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;

import java.io.StringReader;
import java.io.StringWriter;
import java.security.KeyPair;
import java.security.PublicKey;

public class CsrService {

    public PKCS10CertificationRequest createCsr(String subjectDn, KeyPair keyPair) throws Exception {
        X500Name x500Name = new X500Name(subjectDn);

        JcaPKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(x500Name, keyPair.getPublic());

        ContentSigner signer = new JcaContentSignerBuilder(Constants.SIGNATURE_ALGORITHM)
                .build(keyPair.getPrivate());

        return builder.build(signer);
    }

    public String toPem(PKCS10CertificationRequest csr) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(sw)) {
            pemWriter.writeObject(csr);
        }
        return sw.toString();
    }

    public boolean verifySignature(PKCS10CertificationRequest csr) throws Exception {
        return csr.isSignatureValid(new org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder()
                .build(csr.getSubjectPublicKeyInfo()));
    }

    public PKCS10CertificationRequest parsePem(String pem) throws Exception {
        try (PemReader reader = new PemReader(new StringReader(pem))) {
            PemObject pemObject = reader.readPemObject();
            return new PKCS10CertificationRequest(pemObject.getContent());
        }
    }

    public PublicKey getPublicKey(PKCS10CertificationRequest csr) throws Exception {
        return new JcaPKCS10CertificationRequest(csr).getPublicKey();
    }
}