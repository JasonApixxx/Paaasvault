package ru.sut.passvault.crypto;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Набор способов хранения, сконфигурированных ключами приложения. */
public class MethodRegistry {
    /** Способы хранения по коду в порядке добавления. */
    private final Map<String, StorageMethod> methods = new LinkedHashMap<>();

    /**
     * Создаёт реестр из пяти способов хранения.
     *
     * @param feistelKey ключ для шифра Фейстеля
     * @param pepper     «перец» для хеширования с солью
     */
    public MethodRegistry(byte[] feistelKey, byte[] pepper) {
        for (StorageMethod m : List.of(new PlainMethod(), new Base64Method(), new Md5Method(),
                new FeistelMethod(feistelKey), new SaltedHashMethod(pepper))) {
            methods.put(m.code(), m);
        }
    }

    /**
     * Возвращает способ хранения по коду.
     *
     * @param code код способа
     * @return способ хранения
     * @throws IllegalArgumentException если способ с таким кодом не зарегистрирован
     */
    public StorageMethod get(String code) {
        StorageMethod m = methods.get(code);
        if (m == null) throw new IllegalArgumentException("Неизвестный способ хранения: " + code);
        return m;
    }

    /**
     * Все способы хранения.
     *
     * @return список в порядке от наименее к наиболее защищённым
     */
    public List<StorageMethod> all() {
        return new ArrayList<>(methods.values());
    }

    /**
     * Обратимые способы хранения.
     *
     * @return список способов, для которых доступен {@link StorageMethod#decode}
     */
    public List<StorageMethod> reversible() {
        return methods.values().stream().filter(StorageMethod::reversible).toList();
    }
}
