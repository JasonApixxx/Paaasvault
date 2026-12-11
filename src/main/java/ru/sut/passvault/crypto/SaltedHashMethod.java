package ru.sut.passvault.crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Хеширование с солью: PBKDF2-HMAC-SHA256(value, salt || pepper).
 * <p>
 * salt — случайные 16 байт, уникальные для каждого значения, хранятся рядом с хешем;
 * pepper — секрет приложения из защищённого хранилища ключей, в базу не попадает.
 * Формат: {@code pbkdf2_sha256$<итерации>$<salt_b64>$<hash_b64>}.
 */
public class SaltedHashMethod implements StorageMethod {
    /** Число итераций PBKDF2. */
    public static final int ITERATIONS = 100_000;
    /** Длина соли в байтах. */
    public static final int SALT_SIZE = 16;
    /** Криптостойкий генератор соли. */
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Секретный «перец» приложения. */
    private final byte[] pepper;

    /**
     * Создаёт способ хранения.
     *
     * @param pepper секрет приложения, добавляемый к соли
     */
    public SaltedHashMethod(byte[] pepper) {
        this.pepper = pepper.clone();
    }

    /** {@inheritDoc} */
    @Override
    public String code() { return "salted"; }

    /** {@inheritDoc} */
    @Override
    public String title() { return "Хеш с солью"; }

    /** {@inheritDoc} */
    @Override
    public String description() { return "PBKDF2-SHA256 со случайной солью и секретным «перцем» (необратимо)"; }

    /** {@inheritDoc} */
    @Override
    public boolean reversible() { return false; }

    /**
     * Вычисляет PBKDF2-HMAC-SHA256.
     *
     * @param value      хешируемое значение
     * @param salt       соль
     * @param iterations число итераций
     * @return хеш длиной 32 байта
     * @throws IllegalStateException если PBKDF2 недоступен в JRE
     */
    private byte[] hash(String value, byte[] salt, int iterations) {
        byte[] fullSalt = FeistelCipher.concat(salt, pepper);
        // PBEKeySpec принимает пароль как char[]; чтобы корректно учитывать любые
        // символы Unicode, передаём UTF-8 байты значения в виде hex-строки
        char[] chars = HexFormat.of().formatHex(value.getBytes(StandardCharsets.UTF_8)).toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, fullSalt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Хеширует значение со свежей случайной солью.
     *
     * @param value исходное значение
     * @return строка формата {@code pbkdf2_sha256$итерации$соль$хеш}
     */
    @Override
    public String encode(String value) {
        byte[] salt = new byte[SALT_SIZE];
        RANDOM.nextBytes(salt);
        Base64.Encoder b64 = Base64.getEncoder();
        return "pbkdf2_sha256$" + ITERATIONS + "$" + b64.encodeToString(salt)
                + "$" + b64.encodeToString(hash(value, salt, ITERATIONS));
    }

    /**
     * Проверяет значение по хранимой строке (соль и число итераций берутся из неё).
     *
     * @param value  проверяемое значение
     * @param stored строка из базы
     * @return {@code true}, если хеши совпадают; {@code false} также при некорректном формате
     */
    @Override
    public boolean verify(String value, String stored) {
        String[] parts = stored.split("\\$");
        if (parts.length != 4 || !parts[0].equals("pbkdf2_sha256")) return false;
        try {
            int iterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            return MessageDigest.isEqual(hash(value, salt, iterations), expected);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
