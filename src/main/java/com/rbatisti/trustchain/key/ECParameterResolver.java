package com.rbatisti.trustchain.key;

public class ECParameterResolver {
    /**
     * Auxilia a definir a especificação de chaves EC
     * @param keySize tamanho da chave
     * @return String correta correspondente ao tamanho da chave escolhida
     */
    protected static String curvaPorTamanho(int keySize) {
        return switch (keySize) {
            case 256 -> "secp256r1";
            case 384 -> "secp384r1";
            case 521 -> "secp521r1";
            default -> throw new IllegalArgumentException("Key Size " + keySize + " Invalid");
        };

    }
}
