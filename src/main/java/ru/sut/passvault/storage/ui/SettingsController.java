package ru.sut.passvault.ui;

import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.stage.Stage;
import ru.sut.passvault.service.AuthException;
import ru.sut.passvault.service.AuthService;
import ru.sut.passvault.service.Session;

import java.util.Arrays;

/** Контроллер настроек учётной записи (settings.fxml). */
public class SettingsController {
    /** Имя пользователя. */
    @FXML
    private Label header;
    /** Текущий способ хранения. */
    @FXML
    private Label current;
    /** Выбор нового способа хранения. */
    @FXML
    private MethodChooser chooser;
    /** Текущий пароль для подтверждения. */
    @FXML
    private PasswordField password;

    /** Сервис аутентификации. */
    private AuthService auth;
    /** Текущий сеанс. */
    private Session session;
    /** Окно диалога. */
    private Stage stage;
    /** Сеанс после смены способа хранения. */
    private Session result;
    /** Удалена ли учётная запись. */
    private boolean deleted;

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public SettingsController() {
    }

    /**
     * Передаёт контроллеру данные.
     *
     * @param auth    сервис аутентификации
     * @param session текущий сеанс
     * @param stage   окно диалога
     */
    void init(AuthService auth, Session session, Stage stage) {
        this.auth = auth;
        this.session = session;
        this.stage = stage;
        header.setText("Пользователь: " + session.login());
        current.setText("Текущий способ: " + auth.methods().get(session.method()).title());
        chooser.setMethods(auth.methods().all(), session.method());
    }

    /**
     * Новый сеанс после смены способа хранения.
     *
     * @return сеанс или {@code null}, если способ не менялся
     */
    Session result() {
        return result;
    }

    /**
     * Была ли удалена учётная запись.
     *
     * @return {@code true}, если учётная запись удалена
     */
    boolean accountDeleted() {
        return deleted;
    }

    /** Меняет способ хранения логина и пароля. */
    @FXML
    private void onApply() {
        char[] pwd = password.getText().toCharArray();
        try {
            result = auth.changeMethod(session, pwd, chooser.getSelected());
            Dialogs.info(stage, "Готово", "Способ хранения учётных данных изменён");
            stage.close();
        } catch (AuthException e) {
            Dialogs.error(stage, "Ошибка", e.getMessage());
        } finally {
            Arrays.fill(pwd, '\0');
        }
    }

    /** Удаляет учётную запись после подтверждения. */
    @FXML
    private void onDelete() {
        if (!Dialogs.confirm(stage, "Удаление", "Удалить учётную запись и все сохранённые пароли?\n"
                + "Действие необратимо.")) {
            return;
        }
        char[] pwd = password.getText().toCharArray();
        try {
            auth.deleteAccount(session, pwd);
            deleted = true;
            stage.close();
        } catch (AuthException e) {
            Dialogs.error(stage, "Ошибка", e.getMessage());
        } finally {
            Arrays.fill(pwd, '\0');
        }
    }

    /** Закрывает окно без изменений. */
    @FXML
    private void onCancel() {
        stage.close();
    }
}
