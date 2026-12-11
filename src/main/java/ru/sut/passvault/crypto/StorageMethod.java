package ru.sut.passvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Способ хранения строковых данных (паттерн «Стратегия»).
 */
public interface StorageMethod {
    /**
     * Код способа, сохраняемый в базе.
     *
     * @return одно из значений plain, base64, md5, feistel, salted
     */
    String code();

    /**
     * Название для интерфейса.
     *
     * @return человекочитаемое название
     */
    String title();

    /**
     * Краткое описание для интерфейса.
     *
     * @return описание способа
     */
    String description();

    /**
     * Можно ли восстановить исходное значение.
     *
     * @return {@code true} для обратимых способов
     */
    boolean reversible();

    /**
     * Преобразует значение в вид для хранения.
     *
     * @param value исходное значение
     * @return значение для записи в базу
     */
    String encode(String value);

    /**
     * Восстанавливает исходное значение (только для обратимых способов).
     *
     * @param stored значение из базы
     * @return исходное значение
     * @throws UnsupportedOperationException если способ необратим
     * @throws IntegrityException            если шифртекст повреждён
     */
    default String decode(String stored) {
        throw new UnsupportedOperationException("Способ «" + title() + "» необратим");
    }

    /**
     * Проверяет, соответствует ли значение хранимому (сравнение за постоянное время).
     *
     * @param value  проверяемое значение
     * @param stored значение из базы
     * @return {@code true}, если значения соответствуют друг другу
     */
    default boolean verify(String value, String stored) {
        return MessageDigest.isEqual(decode(stored).getBytes(StandardCharsets.UTF_8),
                value.getBytes(StandardCharsets.UTF_8));
    }
}
