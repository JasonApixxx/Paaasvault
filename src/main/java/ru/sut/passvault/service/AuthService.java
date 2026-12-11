package ru.sut.passvault.service;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.crypto.MethodRegistry;
import ru.sut.passvault.crypto.StorageMethod;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.storage.Database;
import ru.sut.passvault.storage.UserRecord;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Регистрация, вход и управление учётной записью пользователя.
 * <p>
 * В журнал не записываются ни пароли, ни логины: логин может храниться
 * в зашифрованном или хешированном виде по выбору пользователя, и запись
 * его в открытом виде в журнал свела бы этот выбор на нет. Вместо логина
 * используется номер учётной записи.
 */
public class AuthService {
    /** Число неудачных попыток до блокировки. */
    public static final int MAX_ATTEMPTS = 5;
    /** Окно подсчёта попыток и длительность блокировки, мс. */
    public static final long LOCK_MILLIS = 60_000;

    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(AuthService.class);

    /** База данных. */
    private final Database db;
    /** Способы хранения учётных данных. */
    private final MethodRegistry methods;
    /** Время неудачных попыток по каждому логину. */
    private final Map<String, Deque<Long>> failures = new HashMap<>();

    /**
     * Создаёт сервис.
     *
     * @param db   база данных
     * @param keys менеджер ключей
     */
    public AuthService(Database db, KeyManager keys) {
        this.db = db;
        this.methods = new MethodRegistry(keys.derive("credentials"), keys.derive("pepper"));
    }

    /**
     * Способы хранения учётных данных.
     *
     * @return реестр способов
     */
    public MethodRegistry methods() {
        return methods;
    }

    /**
     * Поиск пользователя по логину. Логин может храниться зашифрованным или
     * хешированным (в т.ч. с уникальной солью), поэтому введённое значение
     * проверяется способом хранения каждой учётной записи.
     *
     * @param login введённый логин
     * @return найденная учётная запись или пустое значение
     */
    Optional<UserRecord> findUser(String login) {
        for (UserRecord u : db.users()) {
            try {
                if (methods.get(u.method).verify(login, u.loginValue)) return Optional.of(u);
            } catch (RuntimeException e) {
                log.warn("Учётная запись id={} не читается и пропущена: {}", u.id, e.getMessage());
            }
        }
        return Optional.empty();
    }

    /**
     * Регистрирует пользователя.
     *
     * @param login      логин
     * @param password   пароль
     * @param confirm    повтор пароля
     * @param methodCode способ хранения логина и пароля
     * @return номер нового пользователя
     * @throws ValidationException      если логин или пароль некорректны, пароли не совпадают
     *                                  или логин занят
     * @throws IllegalArgumentException если способ хранения неизвестен
     * @throws UncheckedIOException     при ошибке записи в базу
     */
    public int register(String login, char[] password, char[] confirm, String methodCode)
            throws ValidationException {
        login = login.trim();
        String pwd = new String(password);
        Validators.checkLogin(login);
        Validators.checkPassword(pwd);
        if (!pwd.equals(new String(confirm))) throw new ValidationException("Пароли не совпадают");
        StorageMethod m = methods.get(methodCode);
        if (findUser(login).isPresent()) {
            log.info("Отклонена регистрация: логин уже занят");
            throw new ValidationException("Пользователь с таким логином уже существует");
        }
        try {
            int id = db.addUser(m.code(), m.encode(login), m.encode(pwd)).id;
            log.info("Зарегистрирован пользователь id={}, способ хранения: {}", id, m.code());
            return id;
        } catch (IOException e) {
            log.error("Не удалось сохранить нового пользователя", e);
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Сколько секунд осталось до снятия блокировки входа.
     *
     * @param login логин
     * @return число секунд или 0, если логин не заблокирован
     */
    public synchronized long secondsLocked(String login) {
        Deque<Long> times = failures.get(key(login));
        if (times == null) return 0;
        long now = System.currentTimeMillis();
        while (!times.isEmpty() && now - times.peekFirst() >= LOCK_MILLIS) times.pollFirst();
        if (times.size() >= MAX_ATTEMPTS) return (LOCK_MILLIS - (now - times.peekFirst())) / 1000 + 1;
        return 0;
    }

    /**
     * Выполняет вход.
     *
     * @param login    логин
     * @param password пароль
     * @return сеанс пользователя
     * @throws AuthException если поля пустые, логин заблокирован или логин/пароль неверны
     */
    public Session login(String login, char[] password) throws AuthException {
        login = login.trim();
        if (login.isEmpty() || password.length == 0) throw new AuthException("Введите логин и пароль");
        long wait = secondsLocked(login);
        if (wait > 0) {
            log.warn("Попытка входа во время блокировки (осталось {} с)", wait);
            throw new AuthException("Слишком много неудачных попыток. Повторите через " + wait + " с");
        }

        Optional<UserRecord> user = findUser(login);
        boolean ok = false;
        if (user.isPresent()) {
            try {
                ok = methods.get(user.get().method).verify(new String(password), user.get().passwordValue);
            } catch (RuntimeException e) {
                log.error("Пароль пользователя id={} не читается", user.get().id, e);
            }
        }
        synchronized (this) {
            if (!ok) {
                Deque<Long> times = failures.computeIfAbsent(key(login), k -> new ArrayDeque<>());
                times.addLast(System.currentTimeMillis());
                int left = MAX_ATTEMPTS - times.size();
                log.warn("Неудачная попытка входа ({} из {})", times.size(), MAX_ATTEMPTS);
                if (left <= 0) log.warn("Вход заблокирован на {} с после серии ошибок", LOCK_MILLIS / 1000);
                // Сообщение не раскрывает, что именно неверно — логин или пароль
                throw new AuthException("Неверный логин или пароль"
                        + (left > 0 ? " (осталось попыток: " + left + ")" : ""));
            }
            failures.remove(key(login));
        }
        log.info("Вход выполнен: пользователь id={}", user.get().id);
        return new Session(user.get().id, login, user.get().method);
    }

    /**
     * Перезаписывает логин и пароль пользователя другим способом хранения.
     *
     * @param s         текущий сеанс
     * @param password  текущий пароль для подтверждения
     * @param newMethod код нового способа хранения
     * @return сеанс с обновлённым способом хранения
     * @throws AuthException        если пароль неверен
     * @throws UncheckedIOException при ошибке записи в базу
     */
    public Session changeMethod(Session s, char[] password, String newMethod) throws AuthException {
        UserRecord u = checkPassword(s, password);
        StorageMethod m = methods.get(newMethod);
        try {
            db.updateUser(u.id, m.code(), m.encode(s.login()), m.encode(new String(password)));
        } catch (IOException e) {
            log.error("Не удалось сменить способ хранения пользователя id={}", u.id, e);
            throw new UncheckedIOException(e);
        }
        log.info("Пользователь id={} сменил способ хранения: {} -> {}", u.id, s.method(), m.code());
        return new Session(s.userId(), s.login(), m.code());
    }

    /**
     * Удаляет учётную запись вместе со всеми записями хранилища.
     *
     * @param s        текущий сеанс
     * @param password пароль для подтверждения
     * @throws AuthException        если пароль неверен
     * @throws UncheckedIOException при ошибке записи в базу
     */
    public void deleteAccount(Session s, char[] password) throws AuthException {
        UserRecord u = checkPassword(s, password);
        try {
            db.deleteUser(u.id);
        } catch (IOException e) {
            log.error("Не удалось удалить пользователя id={}", u.id, e);
            throw new UncheckedIOException(e);
        }
        log.info("Учётная запись id={} удалена", u.id);
    }

    /**
     * Проверяет пароль текущего пользователя.
     *
     * @param s        сеанс
     * @param password пароль
     * @return учётная запись пользователя
     * @throws AuthException если пользователь не найден или пароль неверен
     */
    private UserRecord checkPassword(Session s, char[] password) throws AuthException {
        UserRecord u = db.user(s.userId()).orElseThrow(() -> new AuthException("Пользователь не найден"));
        if (!methods.get(u.method).verify(new String(password), u.passwordValue)) {
            log.warn("Неверный пароль при подтверждении операции, пользователь id={}", u.id);
            throw new AuthException("Неверный текущий пароль");
        }
        return u;
    }

    /**
     * Ключ счётчика попыток для логина.
     *
     * @param login логин
     * @return нормализованный логин
     */
    private static String key(String login) {
        return login.trim().toLowerCase(Locale.ROOT);
    }
}
