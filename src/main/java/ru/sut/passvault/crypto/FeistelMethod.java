package ru.sut.passvault.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Шифрование собственной реализацией шифра Фейстеля; результат — Base64(IV || C || TAG). */
public class FeistelMethod implements StorageMethod {
    /** Экземпляр шифра на ключе приложения. */
    private final FeistelCipher cipher;

    /**
     * Создаёт способ хранения на заданном ключе.
     *
     * @param key ключ шифрования
     */
    public FeistelMethod(byte[] key) {
        this.cipher = new FeistelCipher(key);
    }

    /** {@inheritDoc} */
    @Override
    public String code() { return "feistel"; }

    /** {@inheritDoc} */
    @Override
    public String title() { return "Шифр Фейстеля"; }

    /** {@inheritDoc} */
    @Override
    public String description() { return "Блочный шифр Фейстеля, 16 раундов, CBC + HMAC (обратимо)"; }

    /** {@inheritDoc} */
    @Override
    public boolean reversible() { return true; }

    /**
     * Шифрует значение.
     *
     * @param value исходное значение
     * @return шифртекст в Base64
     */
    @Override
    public String encode(String value) {
        return Base64.getEncoder().encodeToString(cipher.encrypt(value.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Расшифровывает значение.
     *
     * @param stored шифртекст в Base64
     * @return исходное значение
     * @throws IntegrityException       если шифртекст изменён или зашифрован другим ключом
     * @throws IllegalArgumentException если строка не является корректным Base64
     */
    @Override
    public String decode(String stored) {
        return new String(cipher.decrypt(Base64.getDecoder().decode(stored)), StandardCharsets.UTF_8);
    }
}
