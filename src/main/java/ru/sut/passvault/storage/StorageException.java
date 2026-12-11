package ru.sut.passvault.storage;

/** Файлы данных повреждены или изменены вне приложения. */
public class StorageException extends Exception {
    /**
     * Создаёт исключение.
     *
     * @param message описание ошибки
     */
    public StorageException(String message) {
        super(message);
    }
}
