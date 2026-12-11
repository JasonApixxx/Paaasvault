package ru.sut.passvault.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.storage.Database;
import ru.sut.passvault.storage.UserRecord;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Регистрация и вход")
class AuthServiceTest {
    private static final char[] PWD = "Secret123".toCharArray();

    @TempDir
    Path dir;
    private Database db;
    private AuthService auth;

    @BeforeEach
    void setUp() throws Exception {
        KeyManager keys = KeyManager.open(dir.resolve("keystore.p12"));
        db = new Database(dir, keys.derive("integrity"));
        auth = new AuthService(db, keys);
    }

    @ParameterizedTest(name = "способ {0}")
    @ValueSource(strings = {"plain", "base64", "md5", "feistel", "salted"})
    @DisplayName("Регистрация и вход для каждого способа хранения")
    void registerAndLogin(String method) throws Exception {
        auth.register("user_" + method, PWD, PWD, method);
        Session s = auth.login("user_" + method, PWD);
        assertEquals(method, s.method());
        UserRecord stored = db.users().get(0);
        assertEquals(method.equals("plain"), stored.passwordValue.equals("Secret123"),
                "вид хранения пароля: " + stored.passwordValue);
    }

    @Test
    @DisplayName("Повторный логин отклоняется, даже если хранится хешем с солью")
    void duplicateLogin() throws Exception {
        auth.register("ivanov", PWD, PWD, "salted");
        ValidationException ex = assertThrows(ValidationException.class,
                () -> auth.register("ivanov", PWD, PWD, "plain"));
        assertEquals("Пользователь с таким логином уже существует", ex.getMessage());
    }

    @Test
    @DisplayName("Слабые пароли отклоняются")
    void weakPasswords() {
        for (String weak : List.of("abc", "abcdefghij", "1234567890")) {
            char[] p = weak.toCharArray();
            assertThrows(ValidationException.class, () -> auth.register("weakuser", p, p, "md5"), weak);
        }
    }

    @Test
    @DisplayName("Несовпадающие пароли отклоняются")
    void passwordMismatch() {
        assertThrows(ValidationException.class,
                () -> auth.register("newuser", PWD, "Secret124".toCharArray(), "md5"));
    }

    @Test
    @DisplayName("Некорректный логин отклоняется")
    void invalidLogin() {
        assertThrows(ValidationException.class, () -> auth.register("a b", PWD, PWD, "md5"));
        assertThrows(ValidationException.class, () -> auth.register("ab", PWD, PWD, "md5"));
    }

    @Test
    @DisplayName("Неверный пароль и несуществующий логин дают одинаковое сообщение")
    void sameErrorMessage() throws Exception {
        auth.register("ivanov", PWD, PWD, "md5");
        AuthException e1 = assertThrows(AuthException.class, () -> auth.login("ivanov", "Wrong1234".toCharArray()));
        AuthException e2 = assertThrows(AuthException.class, () -> auth.login("nobody", "Wrong1234".toCharArray()));
        assertTrue(e1.getMessage().startsWith("Неверный логин или пароль"));
        assertTrue(e2.getMessage().startsWith("Неверный логин или пароль"));
    }

    @Test
    @DisplayName("После 5 неудачных попыток вход блокируется даже с верным паролем")
    void lockout() throws Exception {
        auth.register("ivanov", PWD, PWD, "plain");
        for (int i = 0; i < AuthService.MAX_ATTEMPTS; i++) {
            assertThrows(AuthException.class, () -> auth.login("ivanov", "Wrong1234".toCharArray()));
        }
        assertTrue(auth.secondsLocked("ivanov") > 0);
        AuthException ex = assertThrows(AuthException.class, () -> auth.login("ivanov", PWD));
        assertTrue(ex.getMessage().startsWith("Слишком много неудачных попыток"));
    }

    @Test
    @DisplayName("Пустые поля входа отклоняются")
    void emptyFields() {
        assertThrows(AuthException.class, () -> auth.login("", PWD));
        assertThrows(AuthException.class, () -> auth.login("ivanov", new char[0]));
    }

    @Test
    @DisplayName("Смена способа хранения учётных данных")
    void changeMethod() throws Exception {
        auth.register("ivanov", PWD, PWD, "base64");
        Session s = auth.login("ivanov", PWD);
        Session s2 = auth.changeMethod(s, PWD, "feistel");
        assertEquals("feistel", s2.method());
        assertEquals("feistel", auth.login("ivanov", PWD).method());
        assertThrows(AuthException.class, () -> auth.changeMethod(s2, "Bad12345".toCharArray(), "md5"));
    }

    @Test
    @DisplayName("Удаление учётной записи требует пароль и удаляет её")
    void deleteAccount() throws Exception {
        auth.register("ivanov", PWD, PWD, "md5");
        Session s = auth.login("ivanov", PWD);
        assertThrows(AuthException.class, () -> auth.deleteAccount(s, "Bad12345".toCharArray()));
        auth.deleteAccount(s, PWD);
        assertThrows(AuthException.class, () -> auth.login("ivanov", PWD));
    }
}
