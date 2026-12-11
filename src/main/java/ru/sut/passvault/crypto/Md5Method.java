package ru.sut.passvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Хеширование MD5 (необратимо, только проверка). */
public class Md5Method implements StorageMethod {
    /** {@inheritDoc} */
    @Override
    public String code() { return "md5"; }

    /** {@inheritDoc} */
    @Override
    public String title() { return "MD5"; }

    /** {@inheritDoc} */
    @Override
    public String description() { return "Хеш-функция MD5 (необратимо, только проверка)"; }

    /** {@inheritDoc} */
    @Override
    public boolean reversible() { return false; }

    /**
     * Вычисляет MD5 от UTF-8 байтов значения.
     *
     * @param value исходное значение
     * @return хеш в шестнадцатеричном виде (32 символа)
     * @throws IllegalStateException если MD5 недоступен в JRE
     */
    @Override
    public String encode(String value) {
        try {
            byte[] d = MessageDigest.getInstance("MD5").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Сравнивает хеш значения с хранимым хешем.
     *
     * @param value  проверяемое значение
     * @param stored хеш из базы
     * @return {@code true}, если хеши совпадают
     */
    @Override
    public boolean verify(String value, String stored) {
        return MessageDigest.isEqual(encode(value).getBytes(StandardCharsets.US_ASCII),
                stored.getBytes(StandardCharsets.US_ASCII));
    }
}
