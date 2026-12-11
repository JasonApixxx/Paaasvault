package ru.sut.passvault;

import javafx.application.Application;
import ru.sut.passvault.ui.PassVaultApp;

import java.nio.file.Path;

/**
 * Точка входа приложения PassVault.
 * <p>
 * Класс намеренно не наследует {@link Application}: так приложение запускается
 * из обычного исполняемого jar, в котором библиотеки JavaFX лежат на classpath.
 */
public final class Main {
    /** Служебный класс: экземпляры не создаются. */
    private Main() {
    }

    /**
     * Каталог данных: из переменной окружения {@code PASSVAULT_DATA} или {@code ./data}.
     *
     * @return путь к каталогу данных
     */
    public static Path dataDir() {
        String env = System.getenv("PASSVAULT_DATA");
        return env != null && !env.isBlank() ? Path.of(env) : Path.of(System.getProperty("user.home"), ".passvault", "data");
    }

    /**
     * Запускает графическое приложение.
     *
     * @param args аргументы командной строки (передаются в JavaFX)
     */
    public static void main(String[] args) {
        Application.launch(PassVaultApp.class, args);
    }
}
