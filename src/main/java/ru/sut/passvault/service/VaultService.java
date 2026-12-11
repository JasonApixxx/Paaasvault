package ru.sut.passvault.service;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.crypto.MethodRegistry;
import ru.sut.passvault.crypto.StorageMethod;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.storage.Database;
import ru.sut.passvault.storage.EntryRecord;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Операции с записями хранилища текущего пользователя.
 * <p>
 * Для логина и пароля записи доступны все пять способов хранения, как и для учётных данных
 * самого приложения. Если выбран необратимый способ (MD5, хеш с солью), логин и пароль хранятся
 * в виде хеша и не восстанавливаются — их можно только проверить ({@link #verify}). Название
 * сервиса и заметка в этом случае шифруются шифром Фейстеля, чтобы запись можно было показать
 * в списке. Ключ шифра Фейстеля у каждого пользователя свой:
 * {@code K_user = HMAC-SHA256(master, "vault:" + id)}.
 */
public class VaultService {
    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(VaultService.class);
    /** Текст, показываемый вместо логина и пароля, хранящихся в виде хеша. */
    public static final String HASHED = "(хеш)";

    /** База данных. */
    private final Database db;
    /** Способы хранения с ключом текущего пользователя. */
    private final MethodRegistry methods;
    /** Текущий сеанс. */
    private Session session;

    /**
     * Создаёт сервис для пользователя сеанса.
     *
     * @param db      база данных
     * @param keys    менеджер ключей
     * @param session сеанс пользователя
     */
    public VaultService(Database db, KeyManager keys, Session session) {
        this.db = db;
        this.session = session;
        this.methods = new MethodRegistry(keys.derive("vault:" + session.userId()), keys.derive("pepper"));
    }

    /**
     * Обновляет сеанс (например, после смены способа хранения учётных данных).
     *
     * @param session новый сеанс того же пользователя
     */
    public void setSession(Session session) {
        this.session = session;
    }

    /**
     * Способы хранения записей.
     *
     * @return реестр способов
     */
    public MethodRegistry methods() {
        return methods;
    }

    /**
     * Способы хранения, допустимые для записей.
     *
     * @return все пять способов хранения
     */
    public List<StorageMethod> allowedMethods() {
        return methods.all();
    }

    /**
     * Способ хранения служебных полей записи (сервис и заметка).
     *
     * @param m способ хранения логина и пароля
     * @return сам способ, если он обратим, иначе шифр Фейстеля
     */
    private StorageMethod fieldMethod(StorageMethod m) {
        return m.reversible() ? m : methods.get("feistel");
    }

    /**
     * Проверяет пароль или логин записи, хранящиеся в виде хеша.
     *
     * @param id       номер записи
     * @param password {@code true} — проверять пароль, {@code false} — логин
     * @param value    проверяемое значение
     * @return {@code true}, если значение совпадает с сохранённым
     * @throws ValidationException если запись не найдена
     */
    public boolean verify(int id, boolean password, String value) throws ValidationException {
        for (EntryRecord r : db.entries(session.userId())) {
            if (r.id == id) {
                return methods.get(r.method).verify(value, password ? r.password : r.login);
            }
        }
        throw new ValidationException("Запись не найдена");
    }

    /**
     * Расшифрованные записи текущего пользователя.
     *
     * @return список записей; повреждённые помечены флагом {@code damaged}
     */
    public List<Entry> list() {
        List<Entry> result = new ArrayList<>();
        for (EntryRecord r : db.entries(session.userId())) {
            try {
                StorageMethod m = methods.get(r.method);
                StorageMethod f = fieldMethod(m);
                if (m.reversible()) {
                    result.add(new Entry(r.id, r.method, m.decode(r.service), m.decode(r.login),
                            m.decode(r.password), m.decode(r.note), r.updatedAt, false, false));
                } else {
                    result.add(new Entry(r.id, r.method, f.decode(r.service), HASHED, HASHED,
                            f.decode(r.note), r.updatedAt, false, true));
                }
            } catch (RuntimeException e) {
                log.error("Запись id={} пользователя id={} не расшифровывается: {}",
                        r.id, session.userId(), e.getMessage());
                result.add(new Entry(r.id, r.method, "⚠ запись повреждена", "", "", "", r.updatedAt, true, false));
            }
        }
        return result;
    }

    /**
     * Записи в том виде, в котором они хранятся в базе (для демонстрации).
     *
     * @return записи текущего пользователя без расшифрования
     */
    public List<EntryRecord> raw() {
        return db.entries(session.userId());
    }

    /**
     * Добавляет запись.
     *
     * @param service  сервис
     * @param login    логин
     * @param password пароль
     * @param note     заметка
     * @param method   код способа хранения
     * @return номер новой записи
     * @throws ValidationException  если поля пустые или способ неизвестен
     * @throws UncheckedIOException при ошибке записи в базу
     */
    public int add(String service, String login, String password, String note, String method)
            throws ValidationException {
        validate(service, login, password);
        StorageMethod m = method(method);
        StorageMethod f = fieldMethod(m);
        try {
            int id = db.addEntry(session.userId(), m.code(), f.encode(service.trim()), m.encode(login.trim()),
                    m.encode(password), f.encode(note)).id;
            log.info("Пользователь id={} добавил запись id={} ({})", session.userId(), id, m.code());
            return id;
        } catch (IOException e) {
            log.error("Не удалось сохранить запись", e);
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Изменяет запись.
     *
     * @param id       номер записи
     * @param service  сервис
     * @param login    логин
     * @param password пароль
     * @param note     заметка
     * @param method   код способа хранения
     * @throws ValidationException  если поля пустые, способ неизвестен или запись не найдена
     * @throws UncheckedIOException при ошибке записи в базу
     */
    public void update(int id, String service, String login, String password, String note, String method)
            throws ValidationException {
        validate(service, login, password);
        StorageMethod m = method(method);
        StorageMethod f = fieldMethod(m);
        boolean updated;
        try {
            updated = db.updateEntry(id, session.userId(), m.code(), f.encode(service.trim()),
                    m.encode(login.trim()), m.encode(password), f.encode(note));
        } catch (IOException e) {
            log.error("Не удалось изменить запись id={}", id, e);
            throw new UncheckedIOException(e);
        }
        if (!updated) {
            log.warn("Пользователь id={} пытался изменить чужую или несуществующую запись id={}",
                    session.userId(), id);
            throw new ValidationException("Запись не найдена");
        }
        log.info("Пользователь id={} изменил запись id={} ({})", session.userId(), id, m.code());
    }

    /**
     * Удаляет запись.
     *
     * @param id номер записи
     * @throws ValidationException  если запись не найдена или принадлежит другому пользователю
     * @throws UncheckedIOException при ошибке записи в базу
     */
    public void delete(int id) throws ValidationException {
        boolean removed;
        try {
            removed = db.deleteEntry(id, session.userId());
        } catch (IOException e) {
            log.error("Не удалось удалить запись id={}", id, e);
            throw new UncheckedIOException(e);
        }
        if (!removed) {
            log.warn("Пользователь id={} пытался удалить чужую или несуществующую запись id={}",
                    session.userId(), id);
            throw new ValidationException("Запись не найдена");
        }
        log.info("Пользователь id={} удалил запись id={}", session.userId(), id);
    }

    /**
     * Возвращает способ хранения по коду.
     *
     * @param code код способа
     * @return способ хранения
     * @throws ValidationException если способ не выбран или неизвестен
     */
    private StorageMethod method(String code) throws ValidationException {
        if (code == null) throw new ValidationException("Выберите способ хранения");
        try {
            return methods.get(code);
        } catch (IllegalArgumentException e) {
            throw new ValidationException("Неизвестный способ хранения");
        }
    }

    /**
     * Проверяет обязательные поля записи.
     *
     * @param service  сервис
     * @param login    логин
     * @param password пароль
     * @throws ValidationException если одно из полей пустое
     */
    private static void validate(String service, String login, String password) throws ValidationException {
        if (service.isBlank()) throw new ValidationException("Укажите название сервиса");
        if (login.isBlank()) throw new ValidationException("Укажите логин");
        if (password.isEmpty()) throw new ValidationException("Укажите пароль");
    }
}
