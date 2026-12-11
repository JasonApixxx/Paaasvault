package ru.sut.passvault.ui;

import javafx.fxml.FXML;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import ru.sut.passvault.service.AuthService;
import ru.sut.passvault.service.ValidationException;

import java.util.Arrays;

/** Контроллер окна регистрации (register.fxml). */
public class RegisterController {
    /** Поле логина. */
    @FXML
    private TextField login;
    /** Поле пароля. */
    @FXML
    private PasswordField password;
    /** Поле повтора пароля. */
    @FXML
    private PasswordField confirm;
    /** Выбор способа хранения логина и пароля. */
    @FXML
    private MethodChooser chooser;

    /** Сервис аутентификации. */
    private AuthService auth;
    /** Окно диалога. */
    private Stage stage;
    /** Логин зарегистрированного пользователя. */
    private String result;

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public RegisterController() {
    }

    /**
     * Передаёт контроллеру зависимости.
     *
     * @param auth  сервис аутентификации
     * @param stage окно диалога
     */
    void init(AuthService auth, Stage stage) {
        this.auth = auth;
        this.stage = stage;
        chooser.setMethods(auth.methods().all(), "salted");
    }

    /**
     * Результат работы окна.
     *
     * @return логин зарегистрированного пользователя или {@code null}, если окно закрыто без регистрации
     */
    String result() {
        return result;
    }

    /** Регистрирует пользователя. */
    @FXML
    private void onSubmit() {
        char[] p1 = password.getText().toCharArray();
        char[] p2 = confirm.getText().toCharArray();
        try {
            auth.register(login.getText(), p1, p2, chooser.getSelected());
            result = login.getText().trim();
            Dialogs.info(stage, "Регистрация", "Пользователь успешно зарегистрирован");
            stage.close();
        } catch (ValidationException e) {
            Dialogs.error(stage, "Ошибка регистрации", e.getMessage());
        } finally {
            Arrays.fill(p1, '\0');
            Arrays.fill(p2, '\0');
        }
    }

    /** Закрывает окно без регистрации. */
    @FXML
    private void onCancel() {
        stage.close();
    }
}
