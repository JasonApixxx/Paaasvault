package ru.sut.passvault.storage;

/** Учётная запись пользователя приложения в том виде, в котором она хранится. */
public class UserRecord {
    /** Уникальный номер пользователя. */
    public final int id;
    /** Способ хранения логина и пароля. */
    public String method;
    /** Логин в выбранном виде. */
    public String loginValue;
    /** Пароль в выбранном виде. */
    public String passwordValue;
    /** Дата и время регистрации. */
    public final String createdAt;

    /**
     * Создаёт запись.
     *
     * @param id            номер пользователя
     * @param method        код способа хранения
     * @param loginValue    логин в выбранном виде
     * @param passwordValue пароль в выбранном виде
     * @param createdAt     дата регистрации
     */
    public UserRecord(int id, String method, String loginValue, String passwordValue, String createdAt) {
        this.id = id;
        this.method = method;
        this.loginValue = loginValue;
        this.passwordValue = passwordValue;
        this.createdAt = createdAt;
    }
}
