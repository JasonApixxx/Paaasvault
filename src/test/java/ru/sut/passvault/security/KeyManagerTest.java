package ru.sut.passvault.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Хранилище ключей")
class KeyManagerTest {
    @TempDir
    Path dir;

    @Test
    @DisplayName("Ключ создаётся, сохраняется и повторно загружается тем же")
    void createAndReload() throws Exception {
        Path f = dir.resolve("keystore.p12");
        byte[] k1 = KeyManager.open(f).derive("x");
        assertTrue(Files.exists(f));
        assertArrayEquals(k1, KeyManager.open(f).derive("x"));
    }

    @Test
    @DisplayName("Ключи разных целей различаются")
    void purposesDiffer() throws Exception {
        KeyManager km = KeyManager.open(dir.resolve("keystore.p12"));
        assertFalse(java.util.Arrays.equals(km.derive("vault:1"), km.derive("vault:2")));
        assertEquals(32, km.derive("credentials").length);
    }

    @Test
    @DisplayName("Выведенный ключ не лежит в файле в открытом виде")
    void keyNotInPlaintext() throws Exception {
        Path f = dir.resolve("keystore.p12");
        byte[] k = KeyManager.open(f).derive("x");
        String raw = new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(new String(k, StandardCharsets.ISO_8859_1)));
    }

    @Test
    @DisplayName("Повреждённый файл ключей не открывается")
    void corruptedFile() throws Exception {
        Path f = dir.resolve("keystore.p12");
        Files.write(f, new byte[]{1, 2, 3, 4});
        assertThrows(KeyManager.KeyStoreException.class, () -> KeyManager.open(f));
    }
}
