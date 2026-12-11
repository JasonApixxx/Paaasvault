package ru.sut.passvault.ui;

import javafx.fxml.FXML;
import javafx.scene.control.CheckBox;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import ru.sut.passvault.service.Entry;
import ru.sut.passvault.service.ValidationException;
import ru.sut.passvault.service.Validators;
import ru.sut.passvault.service.VaultService;

/** Контроллер окна добавления и изменения записи (entry.fxml). */
public class EntryController {
    /** Длина генерируемого пароля. */
    private static final int GENERATED_LENGTH = 16;

    /** Поле сервиса. */
    @FXML
    private TextField service;
    /** Поле логина. */
    @FXML
    private TextField login;
    /** Скрытое поле пароля. */
    @FXML
    private PasswordField password;
    /** Открытое поле пароля (связано со скрытым). */
    @FXML
    private TextField passwordVisible;
    /** Флажок «Показать пароль». */
    @FXML
    private CheckBox show;
    /** Поле заметки. */
    @FXML
    private TextArea note;
    /** Выбор способа хранения записи. */
    @FXML
    private MethodChooser chooser;

    /** Сервис записей. */
    private VaultService vault;
    /** Редактируемая запись или {@code null}. */
    private Entry entry;
    /** Окно диалога. */
    private Stage stage;
    /** Сохранена ли запись. */
    private boolean saved;

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public EntryController() {
    }

    /**
     * Связывает два поля пароля после загрузки FXML.
     */
    @FXML
    private void initialize() {
        passwordVisible.textProperty().bindBidirectional(password.textProperty());
        passwordVisible.visibleProperty().bind(show.selectedProperty());
        passwordVisible.managedProperty().bind(show.selectedProperty());
        password.visibleProperty().bind(show.selectedProperty().not());
        password.managedProperty().bind(show.selectedProperty().not());
    }

    /**
     * Передаёт контроллеру данные.
     *
     * @param vault сервис записей
     * @param entry редактируемая запись или {@code null} для новой
     * @param stage окно диалога
     */
    void init(VaultService vault, Entry entry, Stage stage) {
        this.vault = vault;
        this.entry = entry;
        this.stage = stage;
        chooser.setMethods(vault.allowedMethods(), entry == null ? "feistel" : entry.method());
        if (entry != null) {
            service.setText(entry.service());
            if (entry.hashed()) {
                login.setPromptText("введите заново (сохранён в виде хеша)");
                password.setPromptText("введите заново (хеш)");
            } else {
                login.setText(entry.login());
                password.setText(entry.password());
            }
            note.setText(entry.note());
        }
    }

    /**
     * Результат работы окна.
     *
     * @return {@code true}, если запись сохранена
     */
    boolean saved() {
        return saved;
    }

    /** Генерирует случайный пароль и показывает его. */
    @FXML
    private void onGenerate() {
        password.setText(Validators.generatePassword(GENERATED_LENGTH));
        show.setSelected(true);
    }

    /** Сохраняет запись. */
    @FXML
    private void onSave() {
        try {
            if (entry == null) {
                vault.add(service.getText(), login.getText(), password.getText(), note.getText(),
                        chooser.getSelected());
            } else {
                vault.update(entry.id(), service.getText(), login.getText(), password.getText(),
                        note.getText(), chooser.getSelected());
            }
            saved = true;
            stage.close();
        } catch (ValidationException e) {
            Dialogs.error(stage, "Ошибка", e.getMessage());
        }
    }

    /** Закрывает окно без сохранения. */
    @FXML
    private void onCancel() {
        stage.close();
    }
}
