package ru.sut.passvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Блочный шифр на основе сбалансированной сети Фейстеля.
 *
 * <ul>
 *   <li>размер блока — 64 бита (две половины по 32 бита);</li>
 *   <li>число раундов — 16;</li>
 *   <li>из ключа разворачиваются 16 раундовых подключей и ключезависимый S-блок.</li>
 * </ul>
 * Данные произвольной длины шифруются в режиме CBC со случайным вектором
 * инициализации и дополнением PKCS#7. Целостность обеспечивает имитовставка
 * HMAC-SHA256 (схема Encrypt-then-MAC). Формат результата: {@code IV || C || TAG}.
 */
public final class FeistelCipher {
    /** Размер блока в байтах. */
    public static final int BLOCK_SIZE = 8;
    /** Число раундов сети Фейстеля. */
    public static final int ROUNDS = 16;
    /** Длина усечённой имитовставки в байтах. */
    public static final int TAG_SIZE = 16;

    /** Криптостойкий генератор для векторов инициализации. */
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Раундовые подключи K_0 … K_15. */
    private final int[] subkeys;
    /** Ключезависимая подстановка байтов. */
    private final int[] sbox;
    /** Ключ для вычисления имитовставки. */
    private final byte[] macKey;

    /**
     * Создаёт шифр на заданном ключе.
     *
     * @param key ключ произвольной длины (рекомендуется 256 бит)
     * @throws IllegalArgumentException если ключ пустой или равен {@code null}
     */
    public FeistelCipher(byte[] key) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("Ключ шифра не может быть пустым");
        }
        // Из основного ключа выводятся независимые ключи шифрования и имитовставки
        byte[] encKey = Hmac.sha256(key, "feistel-enc".getBytes(StandardCharsets.US_ASCII));
        this.macKey = Hmac.sha256(key, "feistel-mac".getBytes(StandardCharsets.US_ASCII));
        this.subkeys = expandKey(encKey);
        this.sbox = makeSbox(encKey);
    }

    // ------------------------------------------------------------------
    // Ключевое расписание
    // ------------------------------------------------------------------

    /**
     * Разворачивает ключ в раундовые подключи: {@code K_i = первые 4 байта SHA-256(key || i)}.
     *
     * @param key ключ шифрования
     * @return массив из {@link #ROUNDS} 32-битных подключей
     */
    private static int[] expandKey(byte[] key) {
        int[] keys = new int[ROUNDS];
        for (int i = 0; i < ROUNDS; i++) {
            byte[] d = sha256(concat(key, intToBytes(i)));
            keys[i] = bytesToInt(d, 0);
        }
        return keys;
    }

    /**
     * Строит ключезависимую подстановку байтов 8x8: перестановку 0..255,
     * перемешанную алгоритмом Фишера–Йетса на потоке SHA-256 от ключа.
     *
     * @param key ключ шифрования
     * @return таблица подстановки из 256 элементов
     */
    private static int[] makeSbox(byte[] key) {
        byte[] stream = new byte[512];
        for (int c = 0; c < 16; c++) {
            byte[] d = sha256(concat(key, "sbox".getBytes(StandardCharsets.US_ASCII), intToBytes(c)));
            System.arraycopy(d, 0, stream, c * 32, 32);
        }
        int[] box = new int[256];
        for (int i = 0; i < 256; i++) box[i] = i;
        for (int i = 255; i > 0; i--) {
            int r = ((stream[2 * i] & 0xFF) << 8) | (stream[2 * i + 1] & 0xFF);
            int j = r % (i + 1);
            int t = box[i]; box[i] = box[j]; box[j] = t;
        }
        return box;
    }

    // ------------------------------------------------------------------
    // Раундовая функция и преобразование блока
    // ------------------------------------------------------------------

    /**
     * Раундовая функция: {@code T = S(R xor K);  F = T xor ROTL(T, 7) xor ROTL(T, 19)}.
     *
     * @param right  правая половина блока
     * @param subkey подключ раунда
     * @return 32-битное значение F(R, K)
     */
    int f(int right, int subkey) {
        int t = right ^ subkey;
        t = (sbox[(t >>> 24) & 0xFF] << 24) | (sbox[(t >>> 16) & 0xFF] << 16)
                | (sbox[(t >>> 8) & 0xFF] << 8) | sbox[t & 0xFF];
        return t ^ Integer.rotateLeft(t, 7) ^ Integer.rotateLeft(t, 19);
    }

    /**
     * Выполняет 16 раундов сети Фейстеля над одним блоком.
     *
     * @param block   блок длиной 8 байт
     * @param decrypt {@code true} — подключи берутся в обратном порядке (расшифрование)
     * @return преобразованный блок
     */
    private byte[] cryptBlock(byte[] block, boolean decrypt) {
        int left = bytesToInt(block, 0);
        int right = bytesToInt(block, 4);
        for (int r = 0; r < ROUNDS; r++) {
            int k = subkeys[decrypt ? ROUNDS - 1 - r : r];
            // L_{i+1} = R_i ;  R_{i+1} = L_i xor F(R_i, K_i)
            int tmp = left ^ f(right, k);
            left = right;
            right = tmp;
        }
        // Финальная перестановка половин: расшифрование — тот же алгоритм
        // с обратным порядком подключей
        return concat(intToBytes(right), intToBytes(left));
    }

    /**
     * Шифрует один блок.
     *
     * @param block открытый блок длиной 8 байт
     * @return зашифрованный блок
     * @throws IllegalArgumentException если длина блока не равна 8 байтам
     */
    public byte[] encryptBlock(byte[] block) {
        checkBlock(block);
        return cryptBlock(block, false);
    }

    /**
     * Расшифровывает один блок.
     *
     * @param block зашифрованный блок длиной 8 байт
     * @return открытый блок
     * @throws IllegalArgumentException если длина блока не равна 8 байтам
     */
    public byte[] decryptBlock(byte[] block) {
        checkBlock(block);
        return cryptBlock(block, true);
    }

    /**
     * Проверяет длину блока.
     *
     * @param block проверяемый блок
     * @throws IllegalArgumentException если длина не равна {@link #BLOCK_SIZE}
     */
    private static void checkBlock(byte[] block) {
        if (block.length != BLOCK_SIZE) throw new IllegalArgumentException("Размер блока должен быть 8 байт");
    }

    // ------------------------------------------------------------------
    // PKCS#7 + CBC + HMAC
    // ------------------------------------------------------------------

    /**
     * Шифрует данные произвольной длины в режиме CBC и добавляет имитовставку.
     *
     * @param plaintext открытые данные
     * @return {@code IV || C || TAG}
     */
    public byte[] encrypt(byte[] plaintext) {
        int pad = BLOCK_SIZE - plaintext.length % BLOCK_SIZE;
        byte[] data = Arrays.copyOf(plaintext, plaintext.length + pad);
        Arrays.fill(data, plaintext.length, data.length, (byte) pad);

        byte[] iv = new byte[BLOCK_SIZE];
        RANDOM.nextBytes(iv);
        byte[] body = new byte[BLOCK_SIZE + data.length];
        System.arraycopy(iv, 0, body, 0, BLOCK_SIZE);

        byte[] prev = iv;
        for (int i = 0; i < data.length; i += BLOCK_SIZE) {
            byte[] block = new byte[BLOCK_SIZE];
            for (int j = 0; j < BLOCK_SIZE; j++) block[j] = (byte) (data[i + j] ^ prev[j]);
            prev = encryptBlock(block);
            System.arraycopy(prev, 0, body, BLOCK_SIZE + i, BLOCK_SIZE);
        }
        byte[] tag = Arrays.copyOf(Hmac.sha256(macKey, body), TAG_SIZE);
        return concat(body, tag);
    }

    /**
     * Проверяет имитовставку и расшифровывает данные.
     *
     * @param token данные в формате {@code IV || C || TAG}
     * @return открытые данные
     * @throws IntegrityException если длина некорректна, имитовставка не совпала
     *                            или нарушено дополнение
     */
    public byte[] decrypt(byte[] token) {
        if (token.length < 2 * BLOCK_SIZE + TAG_SIZE || (token.length - TAG_SIZE) % BLOCK_SIZE != 0) {
            throw new IntegrityException("Некорректная длина шифртекста");
        }
        byte[] body = Arrays.copyOf(token, token.length - TAG_SIZE);
        byte[] tag = Arrays.copyOfRange(token, token.length - TAG_SIZE, token.length);
        byte[] expected = Arrays.copyOf(Hmac.sha256(macKey, body), TAG_SIZE);
        if (!MessageDigest.isEqual(tag, expected)) {
            throw new IntegrityException("Имитовставка не совпала: данные изменены");
        }
        byte[] out = new byte[body.length - BLOCK_SIZE];
        byte[] prev = Arrays.copyOf(body, BLOCK_SIZE);
        for (int i = BLOCK_SIZE; i < body.length; i += BLOCK_SIZE) {
            byte[] block = Arrays.copyOfRange(body, i, i + BLOCK_SIZE);
            byte[] plain = decryptBlock(block);
            for (int j = 0; j < BLOCK_SIZE; j++) out[i - BLOCK_SIZE + j] = (byte) (plain[j] ^ prev[j]);
            prev = block;
        }
        int pad = out[out.length - 1] & 0xFF;
        if (pad < 1 || pad > BLOCK_SIZE) throw new IntegrityException("Некорректное дополнение");
        for (int i = out.length - pad; i < out.length; i++) {
            if ((out[i] & 0xFF) != pad) throw new IntegrityException("Некорректное дополнение");
        }
        return Arrays.copyOf(out, out.length - pad);
    }

    // ------------------------------------------------------------------
    // Вспомогательные функции
    // ------------------------------------------------------------------

    /**
     * Вычисляет SHA-256.
     *
     * @param data входные данные
     * @return хеш длиной 32 байта
     * @throws IllegalStateException если алгоритм недоступен в JRE
     */
    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Соединяет массивы байтов.
     *
     * @param parts соединяемые массивы
     * @return новый массив — конкатенация всех частей
     */
    static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    /**
     * Преобразует число в 4 байта (big-endian).
     *
     * @param v число
     * @return массив из 4 байт
     */
    static byte[] intToBytes(int v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    /**
     * Читает 32-битное число (big-endian) из массива.
     *
     * @param b   массив байтов
     * @param off смещение первого байта
     * @return прочитанное число
     */
    static int bytesToInt(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }
}
