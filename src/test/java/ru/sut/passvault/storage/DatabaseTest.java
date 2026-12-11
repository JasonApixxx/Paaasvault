package ru.sut.passvault.storage;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Файловая база данных")
class DatabaseTest {
    private static final byte[] MAC_KEY = "integrity-key".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;
    private Database db;

    @BeforeEach
    void setUp() throws Exception {
        db = new Database(dir, MAC_KEY);
    }

    @Test
    @DisplayName("Данные сохраняются между запусками, включая табуляцию и переводы строк")
    void persistence() throws Exception {
        UserRecord u = db.addUser("plain", "ivan", "Secret123");
        db.addEntry(u.id, "plain", "mail.ru", "ivan", "a\tb\nc\\d", "заметка");
        Database reopened = new Database(dir, MAC_KEY);
        assertEquals(1, reopened.users().size());
        EntryRecord e = reopened.entries(u.id).get(0);
        assertEquals("a\tb\nc\\d", e.password);
        assertEquals("заметка", e.note);
    }

    @Test
    @DisplayName("Изменение файла вне приложения обнаруживается")
    void tamperDetected() throws Exception {
        db.addUser("plain", "petrov", "Secret123");
        Path users = dir.resolve("users.db");
        Files.writeString(users, Files.readString(users).replace("petrov", "hacker"));
        StorageException ex = assertThrows(StorageException.class, () -> new Database(dir, MAC_KEY));
        assertTrue(ex.getMessage().contains("имитовставка"));
    }

    @Test
    @DisplayName("Файл без строки имитовставки отклоняется")
    void missingMac() throws Exception {
        Files.writeString(dir.resolve("entries.db"), "1\t1\tplain\ta\tb\tc\td\te\tf\n");
        assertThrows(StorageException.class, () -> new Database(dir, MAC_KEY));
    }

    @Test
    @DisplayName("Другим ключом базу открыть нельзя")
    void wrongKey() throws Exception {
        db.addUser("plain", "ivan", "Secret123");
        assertThrows(StorageException.class,
                () -> new Database(dir, "other".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    @DisplayName("Чужую запись нельзя изменить или удалить")
    void ownership() throws Exception {
        UserRecord a = db.addUser("plain", "a", "Secret123");
        UserRecord b = db.addUser("plain", "b", "Secret123");
        EntryRecord e = db.addEntry(a.id, "plain", "s", "l", "p", "");
        assertFalse(db.updateEntry(e.id, b.id, "plain", "x", "x", "x", ""));
        assertFalse(db.deleteEntry(e.id, b.id));
        assertEquals("s", db.entries(a.id).get(0).service);
    }

    @Test
    @DisplayName("Удаление пользователя удаляет его записи")
    void cascadeDelete() throws Exception {
        UserRecord u = db.addUser("plain", "a", "Secret123");
        db.addEntry(u.id, "plain", "s", "l", "p", "");
        db.deleteUser(u.id);
        assertTrue(db.entries(u.id).isEmpty());
        assertTrue(db.user(u.id).isEmpty());
    }

    @Test
    @DisplayName("Экранирование обратимо")
    void escaping() {
        String s = "a\\b\tc\nd\re";
        assertEquals(s, Database.unescape(Database.escape(s)));
        assertFalse(Database.escape(s).contains("\t"));
    }
}
