package ru.sut.passvault.security;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.crypto.Hmac;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Защищённое хранилище ключей приложения.
 * <p>
 * Мастер-ключ (256 бит) генерируется при первом запуске криптостойким генератором
 * {@link SecureRandom} и сохраняется в контейнере PKCS#12 (keystore.p12) как
 * SecretKeyEntry. Контейнер зашифрован паролем, который пользователь не вводит и не знает:
 * он вычисляется приложением из встроенного секрета и «отпечатка» компьютера
 * (имя компьютера, учётная запись и домашний каталог пользователя ОС). Поэтому файл ключей,
 * скопированный на другой компьютер или открытый от имени другой учётной записи, расшифровать нельзя.
 * <p>
 * Из мастер-ключа через HMAC-SHA256 выводятся независимые ключи под конкретные цели:
 * {@code K_purpose = HMAC-SHA256(master, purpose)}.
 */
public final class KeyManager {
    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(KeyManager.class);
    /** Имя записи с мастер-ключом в контейнере. */
    private static final String ALIAS = "passvault-master";
    /** Встроенный секрет приложения (часть пароля контейнера ключей). */
    private static final byte[] APP_SECRET = {
            0x50, 0x56, 0x2d, 0x4b, 0x53, 0x2d, 0x76, 0x31, 0x13, (byte) 0x9e, 0x37, 0x79,
            (byte) 0xb1, 0x7f, 0x4a, 0x7c, 0x15, (byte) 0xa3, 0x2c, 0x61, (byte) 0xd2, 0x08, 0x5e, 0x44};

    /** Мастер-ключ; наружу не передаётся. */
    private final byte[] master;

    /**
     * Создаёт менеджер на загруженном мастер-ключе.
     *
     * @param master мастер-ключ длиной 32 байта
     */
    private KeyManager(byte[] master) {
        this.master = master;
    }

    /**
     * Загружает мастер-ключ или создаёт новый при первом запуске.
     *
     * @param file путь к файлу keystore.p12
     * @return менеджер ключей
     * @throws KeyStoreException если файл повреждён, создан на другом компьютере
     *                           или его невозможно записать
     */
    public static KeyManager open(Path file) throws KeyStoreException {
        char[] password = containerPassword();
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            if (Files.exists(file)) {
                try (InputStream in = Files.newInputStream(file)) {
                    ks.load(in, password);
                }
                KeyStore.Entry entry = ks.getEntry(ALIAS, new KeyStore.PasswordProtection(password));
                if (!(entry instanceof KeyStore.SecretKeyEntry ske)) {
                    throw new KeyStoreException("В хранилище нет мастер-ключа");
                }
                byte[] key = ske.getSecretKey().getEncoded();
                if (key.length != 32) throw new KeyStoreException("Некорректная длина мастер-ключа");
                log.info("Хранилище ключей загружено: {}", file.toAbsolutePath());
                return new KeyManager(key);
            }
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            ks.load(null, password);
            SecretKey secret = new SecretKeySpec(key, "AES");
            ks.setEntry(ALIAS, new KeyStore.SecretKeyEntry(secret), new KeyStore.PasswordProtection(password));
            Files.createDirectories(file.toAbsolutePath().getParent());
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            try (OutputStream out = Files.newOutputStream(tmp)) {
                ks.store(out, password);
            }
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            log.info("Создан новый мастер-ключ: {}", file.toAbsolutePath());
            return new KeyManager(key);
        } catch (IOException | GeneralSecurityException e) {
            log.error("Не удалось открыть хранилище ключей {}", file.toAbsolutePath(), e);
            throw new KeyStoreException("Хранилище ключей недоступно или повреждено: " + e.getMessage(), e);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Вычисляет пароль контейнера: {@code Base64(SHA-256(APP_SECRET || отпечаток машины))}.
     *
     * @return пароль контейнера PKCS#12
     * @throws IllegalStateException если SHA-256 недоступен в JRE
     */
    private static char[] containerPassword() {
        StringBuilder fp = new StringBuilder();
        fp.append(System.getProperty("user.name")).append('|').append(System.getProperty("os.name"));
        String host = System.getenv("COMPUTERNAME");
        if (host == null) host = System.getenv("HOSTNAME");
        fp.append('|').append(host);
        fp.append('|').append(System.getProperty("user.home"));
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(APP_SECRET);
            md.update(fp.toString().getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(md.digest()).toCharArray();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Выводит ключ для заданной цели: {@code HMAC-SHA256(master, purpose)}.
     *
     * @param purpose назначение ключа, например «credentials» или «vault:1»
     * @return ключ длиной 32 байта
     */
    public byte[] derive(String purpose) {
        return Hmac.sha256(master, purpose.getBytes(StandardCharsets.UTF_8));
    }

    /** Исключение при работе с хранилищем ключей. */
    public static class KeyStoreException extends Exception {
        /**
         * Создаёт исключение.
         *
         * @param message описание ошибки
         */
        public KeyStoreException(String message) {
            super(message);
        }

        /**
         * Создаёт исключение с причиной.
         *
         * @param message описание ошибки
         * @param cause   исходное исключение
         */
        public KeyStoreException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
