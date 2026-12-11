package ru.sut.passvault.crypto;

/** Хранение в открытом виде. */
public class PlainMethod implements StorageMethod {
    /** {@inheritDoc} */
    @Override
    public String code() { return "plain"; }

    /** {@inheritDoc} */
    @Override
    public String title() { return "Открытый вид"; }

    /** {@inheritDoc} */
    @Override
    public String description() { return "Данные хранятся как есть, без преобразования"; }

    /** {@inheritDoc} */
    @Override
    public boolean reversible() { return true; }

    /**
     * Возвращает значение без изменений.
     *
     * @param value исходное значение
     * @return то же значение
     */
    @Override
    public String encode(String value) {
        return value;
    }

    /**
     * Возвращает хранимое значение без изменений.
     *
     * @param stored значение из базы
     * @return то же значение
     */
    @Override
    public String decode(String stored) {
        return stored;
    }
}
