package ru.sut.passvault.service;

/** Некорректные входные данные. */
public class ValidationException extends Exception {
    /**
     * Создаёт исключение.
     *
     * @param message сообщение для пользователя
     */
    public ValidationException(String message) {
        super(message);
    }
}
