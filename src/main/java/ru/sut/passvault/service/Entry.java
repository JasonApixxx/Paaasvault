package ru.sut.passvault.service;

/**
 * Расшифрованная запись хранилища для отображения пользователю.
 *
 * @param id        номер записи
 * @param method    код способа хранения
 * @param service   название сервиса
 * @param login     логин
 * @param password  пароль
 * @param note      заметка
 * @param updatedAt дата последнего изменения
 * @param damaged   {@code true}, если запись не удалось расшифровать
 * @param hashed    {@code true}, если логин и пароль хранятся в виде хеша и не восстанавливаются
 */
public record Entry(int id, String method, String service, String login, String password,
                    String note, String updatedAt, boolean damaged, boolean hashed) {
}
