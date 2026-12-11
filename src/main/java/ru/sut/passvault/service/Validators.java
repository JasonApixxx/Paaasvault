package ru.sut.passvault.service;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Проверка логинов и паролей, генерация паролей. */
public final class Validators {
    /** Допустимый формат логина. */
    private static final Pattern LOGIN = Pattern.compile("^[A-Za-zА-Яа-яЁё0-9_.@-]{3,32}$");
    /** Хотя бы одна буква. */
    private static final Pattern LETTER = Pattern.compile("[A-Za-zА-Яа-яЁё]");
    /** Хотя бы одна цифра. */
    private static final Pattern DIGIT = Pattern.compile("\\d");
    /** Строчные буквы генератора (без похожих l, o). */
    private static final String LOWER = "abcdefghijkmnpqrstuvwxyz";
    /** Прописные буквы генератора (без похожих I, O). */
    private static final String UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    /** Цифры генератора (без похожих 0, 1). */
    private static final String DIGITS = "23456789";
    /** Специальные символы генератора. */
    private static final String SYMBOLS = "!@#$%^&*()-_=+?";
    /** Криптостойкий генератор. */
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Служебный класс: экземпляры не создаются. */
    private Validators() {
    }

    /**
     * Проверяет формат логина.
     *
     * @param login логин
     * @throws ValidationException если логин не соответствует формату
     */
    public static void checkLogin(String login) throws ValidationException {
        if (!LOGIN.matcher(login).matches()) {
            throw new ValidationException("Логин: от 3 до 32 символов (буквы, цифры, «_ . @ -»)");
        }
    }

    /**
     * Проверяет сложность пароля.
     *
     * @param password пароль
     * @throws ValidationException если пароль короче 8 символов или не содержит букв и цифр
     */
    public static void checkPassword(String password) throws ValidationException {
        List<String> problems = new ArrayList<>();
        if (password.length() < 8) problems.add("быть не короче 8 символов");
        if (!LETTER.matcher(password).find()) problems.add("содержать буквы");
        if (!DIGIT.matcher(password).find()) problems.add("содержать цифры");
        if (!problems.isEmpty()) {
            throw new ValidationException("Пароль должен " + String.join(", ", problems));
        }
    }

    /**
     * Генерирует случайный пароль; гарантированы строчная и прописная буквы и цифра.
     *
     * @param length длина пароля (не меньше 3)
     * @return сгенерированный пароль
     * @throws IllegalArgumentException если длина меньше 3
     */
    public static String generatePassword(int length) {
        if (length < 3) throw new IllegalArgumentException("Длина пароля должна быть не меньше 3");
        String all = LOWER + UPPER + DIGITS + SYMBOLS;
        while (true) {
            StringBuilder sb = new StringBuilder(length);
            for (int i = 0; i < length; i++) sb.append(all.charAt(RANDOM.nextInt(all.length())));
            String p = sb.toString();
            if (p.chars().anyMatch(Character::isLowerCase) && p.chars().anyMatch(Character::isUpperCase)
                    && p.chars().anyMatch(Character::isDigit)) {
                return p;
            }
        }
    }
}
