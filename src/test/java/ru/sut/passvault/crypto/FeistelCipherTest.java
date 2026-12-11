package ru.sut.passvault.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Шифр Фейстеля")
class FeistelCipherTest {
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private FeistelCipher cipher;

    @BeforeEach
    void setUp() {
        cipher = new FeistelCipher(KEY);
    }

    @Test
    @DisplayName("Блок шифруется и расшифровывается обратно")
    void blockRoundTrip() {
        byte[] block = {1, 2, 3, 4, 5, 6, 7, 8};
        byte[] enc = cipher.encryptBlock(block);
        assertFalse(java.util.Arrays.equals(block, enc), "шифртекст совпал с открытым текстом");
        assertArrayEquals(block, cipher.decryptBlock(enc));
    }

    @Test
    @DisplayName("Лавинный эффект: 1 бит открытого текста меняет около половины бит шифрблока")
    void avalancheEffect() {
        byte[] a = new byte[8];
        byte[] b = new byte[8];
        b[7] = 1;
        byte[] ea = cipher.encryptBlock(a);
        byte[] eb = cipher.encryptBlock(b);
        int diff = 0;
        for (int i = 0; i < 8; i++) diff += Integer.bitCount((ea[i] ^ eb[i]) & 0xFF);
        assertTrue(diff >= 20 && diff <= 44, "изменилось бит: " + diff);
    }

    @ParameterizedTest(name = "длина {0}")
    @ValueSource(ints = {0, 1, 7, 8, 9, 1000})
    @DisplayName("Данные разной длины восстанавливаются без потерь")
    void roundTripLengths(int length) {
        byte[] data = "Пароль123!".repeat(length / 10 + 1).substring(0, length).getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(data, cipher.decrypt(cipher.encrypt(data)));
    }

    @Test
    @DisplayName("Одинаковые данные дают разный шифртекст (случайный IV)")
    void randomIv() {
        byte[] d = "secret".getBytes(StandardCharsets.UTF_8);
        assertFalse(java.util.Arrays.equals(cipher.encrypt(d), cipher.encrypt(d)));
    }

    @Test
    @DisplayName("Изменение одного бита шифртекста обнаруживается (HMAC)")
    void tamperDetected() {
        byte[] t = cipher.encrypt("secret".getBytes(StandardCharsets.UTF_8));
        t[10] ^= 1;
        assertThrows(IntegrityException.class, () -> cipher.decrypt(t));
    }

    @Test
    @DisplayName("Расшифрование чужим ключом невозможно")
    void wrongKey() {
        byte[] t = cipher.encrypt("secret".getBytes(StandardCharsets.UTF_8));
        FeistelCipher other = new FeistelCipher("other-key".getBytes(StandardCharsets.US_ASCII));
        assertThrows(IntegrityException.class, () -> other.decrypt(t));
    }

    @Test
    @DisplayName("Слишком короткий шифртекст отклоняется")
    void shortToken() {
        assertThrows(IntegrityException.class, () -> cipher.decrypt(new byte[10]));
    }

    @Test
    @DisplayName("Пустой ключ и блок неверной длины отклоняются")
    void invalidArguments() {
        assertThrows(IllegalArgumentException.class, () -> new FeistelCipher(new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> cipher.encryptBlock(new byte[7]));
    }
}
