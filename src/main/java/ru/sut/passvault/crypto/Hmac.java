package ru.sut.passvault.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/** Вычисление HMAC-SHA256 (RFC 2104). */
public final class Hmac {
    /** Служебный класс: экземпляры не создаются. */
    private Hmac() {
    }

    /**
     * Вычисляет HMAC-SHA256.
     *
     * @param key  ключ
     * @param data данные
     * @return код аутентификации длиной 32 байта
     * @throws IllegalStateException если алгоритм недоступен в JRE
     */
    public static byte[] sha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 недоступен", e);
        }
    }
}
