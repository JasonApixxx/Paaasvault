package ru.sut.passvault.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.sut.passvault.crypto.IntegrityException;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.storage.Database;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Записи хранилища")
class VaultServiceTest {
    private static final char[] PWD = "Secret123".toCharArray();

    @TempDir
    Path dir;
    private KeyManager keys;
    private Database db;
    private VaultService alice;
    private VaultService bob;

    @BeforeEach
    void setUp() throws Exception {
        keys = KeyManager.open(dir.resolve("keystore.p12"));
        db = new Database(dir, keys.derive("integrity"));
        AuthService auth = new AuthService(db, keys);
        auth.register("alice", PWD, PWD, "salted");
        auth.register("bob", PWD, PWD, "md5");
        alice = new VaultService(db, keys, auth.login("alice", PWD));
        bob = new VaultService(db, keys, auth.login("bob", PWD));
    }

    @Test
    @DisplayName("Добавление, чтение, изменение и удаление записи")
    void crud() throws Exception {
        int id = alice.add("mail.ru", "ivan", "P@ss\tword\n1", "заметка", "feistel");
        Entry e = alice.list().get(0);
        assertEquals("mail.ru", e.service());
        assertEquals("P@ss\tword\n1", e.password());
        assertFalse(alice.raw().get(0).password.contains("P@ss"), "пароль хранится открыто при feistel");

        alice.update(id, "mail.ru", "ivan", "NewPass1", "", "base64");
        assertEquals("NewPass1", alice.list().get(0).password());
        assertEquals("TmV3UGFzczE=", alice.raw().get(0).password);

        alice.delete(id);
        assertTrue(alice.list().isEmpty());
    }

    @Test
    @DisplayName("Для записей доступны все пять способов хранения")
    void allFiveMethods() throws Exception {
        assertEquals(5, alice.allowedMethods().size());
        for (String code : new String[]{"plain", "base64", "md5", "feistel", "salted"}) {
            alice.add("site-" + code, "user-" + code, "Pass" + code, "note", code);
        }
        assertEquals(5, alice.list().size());
    }

    @Test
    @DisplayName("MD5 и хеш с солью: логин и пароль хранятся хешем и только проверяются")
    void hashedEntries() throws Exception {
        int md5 = alice.add("mail.ru", "ivan", "Secret1", "заметка", "md5");
        int salted = alice.add("bank", "petr", "Secret2", "", "salted");
        for (Entry e : alice.list()) {
            assertTrue(e.hashed());
            assertFalse(e.damaged());
            assertEquals(VaultService.HASHED, e.password());
            assertEquals(VaultService.HASHED, e.login());
        }
        assertEquals("mail.ru", alice.list().get(0).service());
        assertEquals("заметка", alice.list().get(0).note());
        assertEquals(32, alice.raw().get(0).password.length());
        assertFalse(alice.raw().get(0).login.contains("ivan"));
        assertFalse(alice.raw().get(1).password.contains("Secret2"));
        assertTrue(alice.verify(md5, true, "Secret1"));
        assertFalse(alice.verify(md5, true, "Wrong"));
        assertTrue(alice.verify(md5, false, "ivan"));
        assertTrue(alice.verify(salted, true, "Secret2"));
        assertFalse(alice.verify(salted, true, "Secret1"));
        assertTrue(alice.verify(salted, false, "petr"));
    }

    @Test
    @DisplayName("Неизвестный способ или его отсутствие отклоняются")
    void unknownMethod() {
        assertThrows(ValidationException.class, () -> alice.add("a", "b", "c", "", "rot13"));
        assertThrows(ValidationException.class, () -> alice.add("a", "b", "c", "", null));
    }

    @Test
    @DisplayName("Пустые обязательные поля отклоняются")
    void requiredFields() {
        assertThrows(ValidationException.class, () -> alice.add(" ", "b", "c", "", "plain"));
        assertThrows(ValidationException.class, () -> alice.add("a", "", "c", "", "plain"));
        assertThrows(ValidationException.class, () -> alice.add("a", "b", "", "", "plain"));
    }

    @Test
    @DisplayName("Пользователь не видит и не может изменить чужие записи")
    void isolation() throws Exception {
        int id = alice.add("bank", "me", "Money123", "", "feistel");
        assertTrue(bob.list().isEmpty());
        assertThrows(ValidationException.class, () -> bob.delete(id));
        assertThrows(ValidationException.class, () -> bob.update(id, "x", "x", "x", "", "plain"));
        assertEquals(1, alice.list().size());
    }

    @Test
    @DisplayName("У пользователей разные ключи шифрования записей")
    void perUserKeys() throws Exception {
        alice.add("bank", "me", "Money123", "", "feistel");
        String stored = alice.raw().get(0).password;
        assertThrows(IntegrityException.class, () -> bob.methods().get("feistel").decode(stored));
    }

    @Test
    @DisplayName("Генератор паролей: длина, состав и случайность")
    void generator() throws Exception {
        String p = Validators.generatePassword(16);
        assertEquals(16, p.length());
        assertDoesNotThrow(() -> Validators.checkPassword(p));
        assertNotEquals(p, Validators.generatePassword(16));
    }
}
