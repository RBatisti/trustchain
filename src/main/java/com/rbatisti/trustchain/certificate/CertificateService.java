package com.rbatisti.trustchain.certificate;

import com.rbatisti.trustchain.Constants;
import com.rbatisti.trustchain.core.CryptoUtils;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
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

    /// migrar para X509v3CertificateBuilder
    private TBSCertificate gerarEstruturaCertificado(
            PublicKey publicKey,
            int serialNumber,
            String name,
            String CAName,
            int days
    ) {


        V3TBSCertificateGenerator generator = new V3TBSCertificateGenerator();

        Date startDate = new Date();
        Time timeStartTime = new Time(startDate);
        generator.setStartDate(timeStartTime);

        Calendar endDate = Calendar.getInstance();
        endDate.setTime(startDate);
        endDate.add(Calendar.DAY_OF_YEAR, days);
        Time timeEndDate = new Time(endDate.getTime());
        generator.setEndDate(timeEndDate);

        generator.setSerialNumber(new ASN1Integer(serialNumber));
        generator.setIssuer(new X500Name(CAName));
        generator.setSubject(new X500Name(name));

        SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());
        generator.setSubjectPublicKeyInfo(keyInfo);

        AlgorithmIdentifier signatureAlgorithm =
                new DefaultSignatureAlgorithmIdentifierFinder()
                        .find(Constants.SIGNATURE_ALGORITHM);

        generator.setSignature(signatureAlgorithm);

        return generator.generateTBSCertificate();
    }



    private DERBitString geraValorDaAssinaturaCertificado(TBSCertificate estruturaCertificado,
                                                         PrivateKey chavePrivadaAc) {
        SecureRandom secureRandom = new SecureRandom();
        try {
            Signature assinador = Signature.getInstance(Constants.SIGNATURE_ALGORITHM);
            assinador.initSign(chavePrivadaAc, secureRandom);

            byte[] dados = estruturaCertificado.getEncoded();
            assinador.update(dados);

            byte[] assinatura = assinador.sign();
            return new DERBitString(assinatura);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Algoritmo da assinatura " + Constants.SIGNATURE_ALGORITHM + " não encontrado.", e);
        } catch (InvalidKeyException | SignatureException e) {
            throw new RuntimeException(e);
        } catch (IOException e) {
            throw new RuntimeException("Erro ao extrair dados da estrutura do certificado", e);
        }
    }


    private X509Certificate gerarCertificado(TBSCertificate estruturaCertificado,
                                            String algoritmoDeAssinatura,
                                            DERBitString valorDaAssinatura) {
        ASN1EncodableVector vetor = new ASN1EncodableVector();

        AlgorithmIdentifier algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder()
                .find(algoritmoDeAssinatura);

        vetor.add(estruturaCertificado);
        vetor.add(algorithmIdentifier);
        vetor.add(valorDaAssinatura);

        DERSequence sequence = new DERSequence(vetor);

        try {
            CertificateFactory fabrica = CertificateFactory.getInstance(Constants.CERTIFICATE_FORMAT);
            return (X509Certificate) fabrica.generateCertificate(
                    new ByteArrayInputStream(sequence.getEncoded())
            );
        } catch (CertificateException | IOException e) {
            throw new RuntimeException(e);
        }

    }

    public X509Certificate generateCertificate(CertificateService certificateService,
                                               PublicKey publicKey, PrivateKey caPrivateKey,
                                               int serialNumber, String name, String caName, int validity) {

        TBSCertificate root_certificateStructure = certificateService.gerarEstruturaCertificado(
                publicKey,
                serialNumber,
                name,
                caName,
                validity
        );

        DERBitString signature = certificateService.geraValorDaAssinaturaCertificado(
                root_certificateStructure,
                caPrivateKey
        );

        X509Certificate certificate = certificateService.gerarCertificado(
                root_certificateStructure,
                Constants.SIGNATURE_ALGORITHM,
                signature
        );

        return certificate;

    }


}

