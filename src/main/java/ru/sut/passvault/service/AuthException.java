package ru.sut.passvault.service;

/** Ошибка аутентификации. */
public class AuthException extends Exception {
    /**
     * Создаёт исключение.
     *
     * @param message сообщение для пользователя
     */
    public AuthException(String message) {
        super(message);
    }
}
