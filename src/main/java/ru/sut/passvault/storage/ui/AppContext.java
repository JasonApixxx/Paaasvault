package ru.sut.passvault.ui;

import javafx.animation.PauseTransition;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.input.InputEvent;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import javafx.util.Duration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.security.KeyManager;
import ru.sut.passvault.service.AuthService;
import ru.sut.passvault.service.Session;
import ru.sut.passvault.storage.Database;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Objects;

/**
 * Общий контекст интерфейса: зависимости, загрузка FXML, переключение экранов,
 * открытие диалогов и автоматическая блокировка сеанса при бездействии.
 */
public class AppContext {
    /** Время бездействия до автоблокировки. */
    static final Duration AUTO_LOCK = Duration.minutes(5);

    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(AppContext.class);
    /** Таблица стилей приложения. */
    private static final String CSS = "/ru/sut/passvault/ui/app.css";

    /** Главное окно. */
    private final Stage stage;
    /** База данных. */
    private final Database db;
    /** Менеджер ключей. */
    private final KeyManager keys;
    /** Сервис аутентификации. */
    private final AuthService auth;
    /** Таймер автоблокировки. */
    private final PauseTransition lockTimer = new PauseTransition(AUTO_LOCK);
    /** Открыт ли сейчас экран хранилища. */
    private boolean vaultOpen;

    /**
     * Создаёт контекст и настраивает главное окно.
     *
     * @param stage главное окно
     * @param db    база данных
     * @param keys  менеджер ключей
     * @param auth  сервис аутентификации
     */
    public AppContext(Stage stage, Database db, KeyManager keys, AuthService auth) {
        this.stage = stage;
        this.db = db;
        this.keys = keys;
        this.auth = auth;
        stage.setTitle("PassVault — менеджер паролей");
        stage.setMinWidth(460);
        stage.setMinHeight(480);
        lockTimer.setOnFinished(e -> autoLock());
    }

    /**
     * База данных.
     *
     * @return база данных
     */
    public Database db() { return db; }

    /**
     * Менеджер ключей.
     *
     * @return менеджер ключей
     */
    public KeyManager keys() { return keys; }

    /**
     * Сервис аутентификации.
     *
     * @return сервис
     */
    public AuthService auth() { return auth; }

    /**
     * Главное окно.
     *
     * @return окно приложения
     */
    public Stage stage() { return stage; }

    /**
     * Загруженное представление: корневой узел и контроллер.
     *
     * @param root       корневой узел
     * @param controller контроллер FXML
     * @param <C>        тип контроллера
     */
    public record View<C>(Parent root, C controller) {
    }

    /**
     * Загружает FXML-файл из ресурсов.
     *
     * @param name имя файла без расширения, например «login»
     * @param <C>  тип контроллера
     * @return корневой узел и контроллер
     * @throws UncheckedIOException если файл не найден или содержит ошибки
     */
    public <C> View<C> load(String name) {
        FXMLLoader loader = new FXMLLoader(AppContext.class.getResource("/ru/sut/passvault/ui/" + name + ".fxml"));
        try {
            Parent root = loader.load();
            return new View<>(root, loader.getController());
        } catch (IOException e) {
            log.error("Ошибка загрузки {}.fxml", name, e);
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Создаёт сцену с таблицей стилей и отслеживанием активности пользователя.
     *
     * @param root корневой узел
     * @return новая сцена
     */
    private Scene scene(Parent root) {
        Scene scene = new Scene(root);
        scene.getStylesheets().add(Objects.requireNonNull(AppContext.class.getResource(CSS)).toExternalForm());
        scene.addEventFilter(InputEvent.ANY, e -> {
            if (vaultOpen) lockTimer.playFromStart();
        });
        return scene;
    }

    /**
     * Показывает экран входа.
     *
     * @param status сообщение под формой или {@code null}
     */
    public void showLogin(String status) {
        vaultOpen = false;
        lockTimer.stop();
        View<LoginController> v = load("login");
        v.controller().init(this, status);
        switchTo(v.root(), 460, 520);
    }

    /**
     * Показывает экран хранилища.
     *
     * @param session сеанс вошедшего пользователя
     */
    public void showVault(Session session) {
        View<VaultController> v = load("vault");
        v.controller().init(this, session);
        switchTo(v.root(), 940, 560);
        vaultOpen = true;
        lockTimer.playFromStart();
    }

    /**
     * Заменяет содержимое главного окна.
     *
     * @param root   новый корневой узел
     * @param width  ширина окна
     * @param height высота окна
     */
    private void switchTo(Parent root, double width, double height) {
        stage.setScene(scene(root));
        stage.setWidth(width);
        stage.setHeight(height);
        stage.centerOnScreen();
    }

    /**
     * Создаёт модальное диалоговое окно поверх главного.
     *
     * @param view  загруженное представление
     * @param title заголовок окна
     * @return окно (ещё не показано)
     */
    public Stage dialog(View<?> view, String title) {
        Stage d = new Stage();
        d.initOwner(stage);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle(title);
        d.setResizable(false);
        d.setScene(scene(view.root()));
        return d;
    }

    /** Закрывает все диалоги и возвращает экран входа после бездействия. */
    private void autoLock() {
        log.info("Сеанс заблокирован после {} мин бездействия", (int) AUTO_LOCK.toMinutes());
        for (Window w : new ArrayList<>(Window.getWindows())) {
            if (w != stage && w instanceof Stage s) s.close();
        }
        showLogin("Сеанс заблокирован из-за бездействия");
    }
}
