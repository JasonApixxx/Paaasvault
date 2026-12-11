package ru.sut.passvault.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Способы хранения")
class StorageMethodTest {
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private MethodRegistry registry;

    @BeforeEach
    void setUp() {
        registry = new MethodRegistry(KEY, "pepper".getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    @DisplayName("Base64: известный вектор RFC 4648 и обратное преобразование")
    void base64() {
        StorageMethod m = registry.get("base64");
        assertEquals("YWRtaW4=", m.encode("admin"));
        assertEquals("admin", m.decode("YWRtaW4="));
    }

    @Test
    @DisplayName("MD5: известный вектор RFC 1321, проверка и необратимость")
    void md5() {
        StorageMethod m = registry.get("md5");
        assertEquals("900150983cd24fb0d6963f7d28e17f72", m.encode("abc"));
        assertTrue(m.verify("abc", m.encode("abc")));
        assertFalse(m.verify("abd", m.encode("abc")));
        assertThrows(UnsupportedOperationException.class, () -> m.decode("x"));
    }

    @Test
    @DisplayName("Хеш с солью: один пароль даёт разные хеши, проверка проходит")
    void saltedUniqueHashes() {
        StorageMethod m = registry.get("salted");
        String h1 = m.encode("Qwerty123");
        String h2 = m.encode("Qwerty123");
        assertNotEquals(h1, h2, "хеши совпали — соль не работает");
        assertTrue(m.verify("Qwerty123", h1));
        assertTrue(m.verify("Qwerty123", h2));
        assertFalse(m.verify("Qwerty124", h1));
        assertTrue(h1.startsWith("pbkdf2_sha256$100000$"));
    }

    @Test
    @DisplayName("Хеш с солью: без секретного «перца» проверка не проходит")
    void saltedNeedsPepper() {
        String h = registry.get("salted").encode("Qwerty123");
        MethodRegistry other = new MethodRegistry(KEY, "another".getBytes(StandardCharsets.US_ASCII));
        assertFalse(other.get("salted").verify("Qwerty123", h));
    }

    @Test
    @DisplayName("Хеш с солью: строка неверного формата не принимается")
    void saltedMalformed() {
        assertFalse(registry.get("salted").verify("x", "garbage"));
        assertFalse(registry.get("salted").verify("x", "pbkdf2_sha256$abc$!!$!!"));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"plain", "base64", "feistel"})
    @DisplayName("Обратимые способы восстанавливают значение, включая кириллицу и спецсимволы")
    void reversibleRoundTrip(String code) {
        StorageMethod m = registry.get(code);
        String value = "Пароль\t123 !@#";
        assertEquals(value, m.decode(m.encode(value)));
        assertTrue(m.verify(value, m.encode(value)));
    }

    @Test
    @DisplayName("Реестр: обратимые способы — plain, base64, feistel")
    void reversibleList() {
        assertEquals(List.of("plain", "base64", "feistel"),
                registry.reversible().stream().map(StorageMethod::code).toList());
        assertEquals(5, registry.all().size());
    }

    @Test
    @DisplayName("Реестр: неизвестный способ отклоняется")
    void unknownMethod() {
        assertThrows(IllegalArgumentException.class, () -> registry.get("rot13"));
    }
}
