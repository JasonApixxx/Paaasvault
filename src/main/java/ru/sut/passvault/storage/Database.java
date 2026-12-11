package ru.sut.passvault.storage;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.crypto.Hmac;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * Файловая база данных приложения.
 * <p>
 * Данные хранятся в двух текстовых файлах (UTF-8): users.db и entries.db.
 * Каждая строка — одна запись, поля разделены табуляцией. Первая строка файла
 * содержит имитовставку HMAC-SHA256 от остального содержимого, вычисленную на
 * ключе приложения. Если файл изменён вне приложения, при загрузке это будет
 * обнаружено и работа будет прекращена.
 */
public class Database {
    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(Database.class);
    /** Файл учётных записей. */
    private static final String USERS_FILE = "users.db";
    /** Файл записей хранилища. */
    private static final String ENTRIES_FILE = "entries.db";
    /** Префикс строки с имитовставкой. */
    private static final String MAC_PREFIX = "#HMAC ";
    /** Формат даты и времени. */
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** Каталог данных. */
    private final Path dir;
    /** Ключ имитовставки. */
    private final byte[] macKey;
    /** Учётные записи. */
    private final List<UserRecord> users = new ArrayList<>();
    /** Записи хранилища всех пользователей. */
    private final List<EntryRecord> entries = new ArrayList<>();
    /** Следующий свободный номер пользователя. */
    private int nextUserId = 1;
    /** Следующий свободный номер записи. */
    private int nextEntryId = 1;

    /**
     * Открывает базу данных и проверяет целостность файлов.
     *
     * @param dir    каталог данных (создаётся при необходимости)
     * @param macKey ключ имитовставки
     * @throws IOException      при ошибке чтения
     * @throws StorageException если файлы повреждены или изменены вне приложения
     */
    public Database(Path dir, byte[] macKey) throws IOException, StorageException {
        this.dir = dir.isAbsolute() ? dir: Path.of(System.getProperty("user.home"), ".passvault").resolve(dir);
        this.macKey = macKey.clone();
        Files.createDirectories(dir);
        load();
        log.info("База данных открыта: {} (пользователей: {}, записей: {})",
                dir.toAbsolutePath(), users.size(), entries.size());
    }

    // ------------------------------------------------------------------
    // Пользователи
    // ------------------------------------------------------------------

    /**
     * Список учётных записей.
     *
     * @return копия списка пользователей
     */
    public synchronized List<UserRecord> users() {
        return new ArrayList<>(users);
    }

    /**
     * Поиск пользователя по номеру.
     *
     * @param id номер пользователя
     * @return пользователь или пустое значение
     */
    public synchronized Optional<UserRecord> user(int id) {
        return users.stream().filter(u -> u.id == id).findFirst();
    }

    /**
     * Добавляет пользователя.
     *
     * @param method   код способа хранения
     * @param login    логин в выбранном виде
     * @param password пароль в выбранном виде
     * @return созданная запись
     * @throws IOException при ошибке записи
     */
    public synchronized UserRecord addUser(String method, String login, String password) throws IOException {
        UserRecord u = new UserRecord(nextUserId++, method, login, password, now());
        users.add(u);
        saveUsers();
        return u;
    }

    /**
     * Обновляет учётные данные пользователя.
     *
     * @param id       номер пользователя
     * @param method   новый способ хранения
     * @param login    логин в новом виде
     * @param password пароль в новом виде
     * @throws IOException                       при ошибке записи
     * @throws java.util.NoSuchElementException если пользователь не найден
     */
    public synchronized void updateUser(int id, String method, String login, String password) throws IOException {
        UserRecord u = user(id).orElseThrow();
        u.method = method;
        u.loginValue = login;
        u.passwordValue = password;
        saveUsers();
    }

    /**
     * Удаляет пользователя и все его записи.
     *
     * @param id номер пользователя
     * @throws IOException при ошибке записи
     */
    public synchronized void deleteUser(int id) throws IOException {
        users.removeIf(u -> u.id == id);
        entries.removeIf(e -> e.userId == id);
        saveUsers();
        saveEntries();
    }

    // ------------------------------------------------------------------
    // Записи хранилища
    // ------------------------------------------------------------------

    /**
     * Записи указанного пользователя.
     *
     * @param userId номер владельца
     * @return неизменяемый список записей
     */
    public synchronized List<EntryRecord> entries(int userId) {
        return entries.stream().filter(e -> e.userId == userId).toList();
    }

    /**
     * Добавляет запись.
     *
     * @param userId   номер владельца
     * @param method   способ хранения
     * @param service  сервис
     * @param login    логин
     * @param password пароль
     * @param note     заметка
     * @return созданная запись
     * @throws IOException при ошибке записи
     */
    public synchronized EntryRecord addEntry(int userId, String method, String service, String login,
                                             String password, String note) throws IOException {
        String ts = now();
        EntryRecord e = new EntryRecord(nextEntryId++, userId, method, service, login, password, note, ts, ts);
        entries.add(e);
        saveEntries();
        return e;
    }

    /**
     * Изменяет запись, принадлежащую указанному пользователю.
     *
     * @param id       номер записи
     * @param userId   номер владельца
     * @param method   способ хранения
     * @param service  сервис
     * @param login    логин
     * @param password пароль
     * @param note     заметка
     * @return {@code false}, если запись не найдена или принадлежит другому пользователю
     * @throws IOException при ошибке записи
     */
    public synchronized boolean updateEntry(int id, int userId, String method, String service, String login,
                                            String password, String note) throws IOException {
        for (EntryRecord e : entries) {
            if (e.id == id && e.userId == userId) {
                e.method = method;
                e.service = service;
                e.login = login;
                e.password = password;
                e.note = note;
                e.updatedAt = now();
                saveEntries();
                return true;
            }
        }
        return false;
    }

    /**
     * Удаляет запись, принадлежащую указанному пользователю.
     *
     * @param id     номер записи
     * @param userId номер владельца
     * @return {@code false}, если запись не найдена или принадлежит другому пользователю
     * @throws IOException при ошибке записи
     */
    public synchronized boolean deleteEntry(int id, int userId) throws IOException {
        boolean removed = entries.removeIf(e -> e.id == id && e.userId == userId);
        if (removed) saveEntries();
        return removed;
    }

    // ------------------------------------------------------------------
    // Чтение и запись файлов
    // ------------------------------------------------------------------

    /**
     * Загружает оба файла в память.
     *
     * @throws IOException      при ошибке чтения
     * @throws StorageException если файл повреждён или изменён
     */
    private void load() throws IOException, StorageException {
        for (String[] f : readFile(USERS_FILE)) {
            if (f.length != 5) throw corrupted("Повреждена строка в " + USERS_FILE);
            UserRecord u = new UserRecord(parseId(f[0]), f[1], f[2], f[3], f[4]);
            users.add(u);
            nextUserId = Math.max(nextUserId, u.id + 1);
        }
        for (String[] f : readFile(ENTRIES_FILE)) {
            if (f.length != 9) throw corrupted("Повреждена строка в " + ENTRIES_FILE);
            EntryRecord e = new EntryRecord(parseId(f[0]), parseId(f[1]),
                    f[2], f[3], f[4], f[5], f[6], f[7], f[8]);
            entries.add(e);
            nextEntryId = Math.max(nextEntryId, e.id + 1);
        }
    }

    /**
     * Разбирает числовой идентификатор.
     *
     * @param s строка с числом
     * @return число
     * @throws StorageException если строка не является числом
     */
    private static int parseId(String s) throws StorageException {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            throw corrupted("Некорректный идентификатор: " + s);
        }
    }

    /**
     * Создаёт исключение о повреждении и записывает его в журнал.
     *
     * @param message описание ошибки
     * @return исключение для выбрасывания
     */
    private static StorageException corrupted(String message) {
        log.error(message);
        return new StorageException(message);
    }

    /**
     * Читает файл, проверяет имитовставку и разбивает строки на поля.
     *
     * @param name имя файла
     * @return строки файла, разбитые на поля; пустой список, если файла нет
     * @throws IOException      при ошибке чтения
     * @throws StorageException если нет имитовставки или она не совпала
     */
    private List<String[]> readFile(String name) throws IOException, StorageException {
        Path file = dir.resolve(name);
        List<String[]> rows = new ArrayList<>();
        if (!Files.exists(file)) {
            log.debug("Файл {} отсутствует, будет создан при первой записи", name);
            return rows;
        }
        String content = Files.readString(file, StandardCharsets.UTF_8);
        int nl = content.indexOf('\n');
        if (!content.startsWith(MAC_PREFIX) || nl < 0) {
            throw corrupted("Файл " + name + " повреждён: нет имитовставки");
        }
        String mac = content.substring(MAC_PREFIX.length(), nl).trim();
        String body = content.substring(nl + 1);
        if (!MessageDigest.isEqual(mac.getBytes(StandardCharsets.US_ASCII),
                mac(body).getBytes(StandardCharsets.US_ASCII))) {
            throw corrupted("Файл " + name + " изменён вне приложения (имитовставка не совпала)");
        }
        for (String line : body.split("\n")) {
            if (line.isEmpty()) continue;
            String[] parts = line.split("\t", -1);
            for (int i = 0; i < parts.length; i++) parts[i] = unescape(parts[i]);
            rows.add(parts);
        }
        return rows;
    }

    /**
     * Сохраняет файл учётных записей.
     *
     * @throws IOException при ошибке записи
     */
    private void saveUsers() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (UserRecord u : users) {
            row(sb, String.valueOf(u.id), u.method, u.loginValue, u.passwordValue, u.createdAt);
        }
        writeFile(USERS_FILE, sb.toString());
    }

    /**
     * Сохраняет файл записей хранилища.
     *
     * @throws IOException при ошибке записи
     */
    private void saveEntries() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (EntryRecord e : entries) {
            row(sb, String.valueOf(e.id), String.valueOf(e.userId), e.method, e.service, e.login,
                    e.password, e.note, e.createdAt, e.updatedAt);
        }
        writeFile(ENTRIES_FILE, sb.toString());
    }

    /**
     * Атомарно записывает файл с имитовставкой: сначала во временный файл, затем переименование.
     *
     * @param name имя файла
     * @param body содержимое без строки имитовставки
     * @throws IOException при ошибке записи
     */
    private void writeFile(String name, String body) throws IOException {
        Path file = dir.resolve(name);
        Path tmp = dir.resolve(name + ".tmp");
        try {
            Files.writeString(tmp, MAC_PREFIX + mac(body) + "\n" + body, StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            log.debug("Файл {} сохранён", name);
        } catch (IOException e) {
            log.error("Ошибка записи файла {}", file, e);
            throw e;
        }
    }

    /**
     * Вычисляет имитовставку содержимого.
     *
     * @param body содержимое файла
     * @return HMAC-SHA256 в шестнадцатеричном виде
     */
    private String mac(String body) {
        return HexFormat.of().formatHex(Hmac.sha256(macKey, body.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Добавляет строку с экранированными полями, разделёнными табуляцией.
     *
     * @param sb     буфер
     * @param fields значения полей
     */
    private static void row(StringBuilder sb, String... fields) {
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) sb.append('\t');
            sb.append(escape(fields[i]));
        }
        sb.append('\n');
    }

    /**
     * Экранирует обратную косую черту, табуляцию и переводы строк.
     *
     * @param s исходная строка
     * @return экранированная строка
     */
    static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r");
    }

    /**
     * Восстанавливает экранированную строку.
     *
     * @param s экранированная строка
     * @return исходная строка
     */
    static String unescape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                sb.append(switch (n) {
                    case 't' -> '\t';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    default -> n;
                });
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * Текущие дата и время.
     *
     * @return строка формата {@code yyyy-MM-dd HH:mm:ss}
     */
    private static String now() {
        return LocalDateTime.now().format(TS);
    }

    /**
     * Каталог данных.
     *
     * @return путь к каталогу
     */
    public Path directory() {
        return dir;
    }
}
