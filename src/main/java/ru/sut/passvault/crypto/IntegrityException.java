package ru.sut.passvault.crypto;

/** Шифртекст повреждён или подделан. */
public class IntegrityException extends RuntimeException {
    /**
     * Создаёт исключение.
     *
     * @param message описание ошибки
     */
    public IntegrityException(String message) {
        super(message);
    }
}
