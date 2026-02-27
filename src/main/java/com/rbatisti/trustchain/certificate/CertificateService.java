package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Date;

/**
 * Classe responsável por gerar certificados no padrão X.509.
 * <p>
 * Um certificado é basicamente composto por três partes, que são:
 * <ul>
 * <li>
 * Estrutura de informações do certificado;
 * </li>
 * <li>
 * Algoritmo de assinatura;
 * </li>
 * <li>
 * Valor da assinatura.
 * </li>
 * </ul>
 */
public class CertificateService {

    public X509Certificate generateCertificate(
            CertificateService certificateService,
            PublicKey publicKey,
            PrivateKey caPrivateKey,
            int serialNumber,
            String name,
            String caName,
            int validity
    ) {
        try {
            Date startDate = new Date();
            Calendar calendar = Calendar.getInstance();
            calendar.setTime(startDate);
            calendar.add(Calendar.DAY_OF_YEAR, validity);
            Date endDate = calendar.getTime();

            SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());

            X509v3CertificateBuilder builder =
                    new X509v3CertificateBuilder(
                            new X500Name(caName),
                            BigInteger.valueOf(serialNumber),
                            startDate,
                            endDate,
                            new X500Name(name),
                            keyInfo
                    );

            ContentSigner signer = new JcaContentSignerBuilder(
                    Constants.SIGNATURE_ALGORITHM).build(caPrivateKey);

            X509CertificateHolder holder = builder.build(signer);

            return new JcaX509CertificateConverter().getCertificate(holder);

        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }


}

