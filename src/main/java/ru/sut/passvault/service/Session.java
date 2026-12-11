package ru.sut.passvault.service;

/**
 * Сеанс вошедшего пользователя.
 *
 * @param userId номер пользователя
 * @param login  логин, введённый при входе
 * @param method код способа хранения учётных данных
 */
public record Session(int userId, String login, String method) {
}
