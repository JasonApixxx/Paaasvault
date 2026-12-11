package ru.sut.passvault.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Кодирование Base64 (обратимо, ключа не требует). */
public class Base64Method implements StorageMethod {
    /** {@inheritDoc} */
    @Override
    public String code() { return "base64"; }

    /** {@inheritDoc} */
    @Override
    public String title() { return "Base64"; }

    /** {@inheritDoc} */
    @Override
    public String description() { return "Кодирование Base64 (обратимо, не является шифрованием)"; }

    /** {@inheritDoc} */
    @Override
    public boolean reversible() { return true; }

    /**
     * Кодирует UTF-8 байты значения в Base64.
     *
     * @param value исходное значение
     * @return строка Base64
     */
    @Override
    public String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Декодирует строку Base64.
     *
     * @param stored строка Base64
     * @return исходное значение
     * @throws IllegalArgumentException если строка не является корректным Base64
     */
    @Override
    public String decode(String stored) {
        return new String(Base64.getDecoder().decode(stored), StandardCharsets.UTF_8);
    }
}
