package ru.sut.passvault.ui;

import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import ru.sut.passvault.service.AuthException;
import ru.sut.passvault.service.Session;

import java.util.Arrays;

/** Контроллер экрана входа (login.fxml). */
public class LoginController {
    /** Поле логина. */
    @FXML
    private TextField login;
    /** Поле пароля. */
    @FXML
    private PasswordField password;
    /** Строка состояния для сообщений об ошибках. */
    @FXML
    private Label status;

    /** Контекст приложения. */
    private AppContext ctx;

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public LoginController() {
    }

    /**
     * Передаёт контроллеру контекст.
     *
     * @param ctx     контекст приложения
     * @param message начальное сообщение или {@code null}
     */
    void init(AppContext ctx, String message) {
        this.ctx = ctx;
        status.setText(message == null ? "" : message);
        Platform.runLater(login::requestFocus);
    }

    /** Переводит фокус на поле пароля по Enter в поле логина. */
    @FXML
    private void focusPassword() {
        password.requestFocus();
    }

    /** Выполняет вход по кнопке «Войти» или Enter в поле пароля. */
    @FXML
    private void onLogin() {
        char[] pwd = password.getText().toCharArray();
        try {
            Session s = ctx.auth().login(login.getText(), pwd);
            password.clear();
            ctx.showVault(s);
        } catch (AuthException e) {
            status.setText(e.getMessage());
            password.clear();
        } finally {
            Arrays.fill(pwd, '\0');
        }
    }

    /** Открывает окно регистрации. */
    @FXML
    private void onRegister() {
        AppContext.View<RegisterController> v = ctx.load("register");
        Stage d = ctx.dialog(v, "Регистрация пользователя");
        v.controller().init(ctx.auth(), d);
        d.showAndWait();
        String registered = v.controller().result();
        if (registered != null) {
            login.setText(registered);
            status.setText("");
            password.requestFocus();
        }
    }
}
