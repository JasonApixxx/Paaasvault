package ru.sut.passvault.ui;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.stage.Stage;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.Main;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.service.AuthService;
import ru.sut.passvault.storage.Database;

import java.nio.file.Path;

/** JavaFX-приложение: открывает ключи и базу данных и показывает экран входа. */
public class PassVaultApp extends Application {
    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(PassVaultApp.class);

    /**
     * Создаёт приложение (вызывается средой JavaFX).
     */
    public PassVaultApp() {
    }

    /**
     * Инициализирует ключи и базу данных и открывает главное окно.
     *
     * @param stage главное окно, созданное JavaFX
     */
    @Override
    public void start(Stage stage) {
        log.info("Запуск PassVault, Java {}, JavaFX {}",
                System.getProperty("java.version"), System.getProperty("javafx.runtime.version"));
        try {
            Path dir = Main.dataDir();
            KeyManager keys = KeyManager.open(dir.resolve("keystore.p12"));
            Database db = new Database(dir, keys.derive("integrity"));
            AppContext ctx = new AppContext(stage, db, keys, new AuthService(db, keys));
            ctx.showLogin(null);
            stage.show();
        } catch (Exception e) {
            log.fatal("Приложение не может быть запущено", e);
            Dialogs.error(null, "PassVault", "Не удалось запустить приложение:\n" + e.getMessage());
            Platform.exit();
        }
    }

    /** Записывает в журнал завершение работы. */
    @Override
    public void stop() {
        log.info("Приложение завершено");
    }
}
