package ru.sut.passvault.storage;

/** Запись хранилища (данные стороннего сервиса) в том виде, в котором она хранится. */
public class EntryRecord {
    /** Номер записи. */
    public final int id;
    /** Номер владельца. */
    public final int userId;
    /** Код способа хранения. */
    public String method;
    /** Название сервиса в выбранном виде. */
    public String service;
    /** Логин в выбранном виде. */
    public String login;
    /** Пароль в выбранном виде. */
    public String password;
    /** Заметка в выбранном виде. */
    public String note;
    /** Дата создания. */
    public final String createdAt;
    /** Дата последнего изменения. */
    public String updatedAt;

    /**
     * Создаёт запись.
     *
     * @param id        номер записи
     * @param userId    номер владельца
     * @param method    код способа хранения
     * @param service   сервис
     * @param login     логин
     * @param password  пароль
     * @param note      заметка
     * @param createdAt дата создания
     * @param updatedAt дата изменения
     */
    public EntryRecord(int id, int userId, String method, String service, String login,
                       String password, String note, String createdAt, String updatedAt) {
        this.id = id;
        this.userId = userId;
        this.method = method;
        this.service = service;
        this.login = login;
        this.password = password;
        this.note = note;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }
}
