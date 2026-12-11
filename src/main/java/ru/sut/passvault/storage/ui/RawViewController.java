package ru.sut.passvault.ui;

import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import ru.sut.passvault.service.Session;
import ru.sut.passvault.service.VaultService;
import ru.sut.passvault.storage.Database;
import ru.sut.passvault.storage.EntryRecord;
import ru.sut.passvault.storage.UserRecord;

/** Контроллер окна «Содержимое базы данных» (rawview.fxml). */
public class RawViewController {
    /** Таблица с учётной записью пользователя. */
    @FXML
    private TableView<String[]> usersTable;
    /** Таблица с записями пользователя. */
    @FXML
    private TableView<String[]> entriesTable;
    /** Путь к каталогу данных. */
    @FXML
    private Label path;

    /** Окно диалога. */
    private Stage stage;

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public RawViewController() {
    }

    /**
     * Заполняет таблицы данными текущего пользователя в том виде, в котором они хранятся.
     *
     * @param db      база данных
     * @param vault   сервис записей
     * @param session текущий сеанс
     * @param stage   окно диалога
     * @throws java.util.NoSuchElementException если учётная запись не найдена
     */
    void init(Database db, VaultService vault, Session session, Stage stage) {
        this.stage = stage;
        UserRecord u = db.user(session.userId()).orElseThrow();
        columns(usersTable, new String[]{"id", "method", "login_value", "password_value"},
                new double[]{40, 70, 280, 440});
        usersTable.getItems().add(new String[]{String.valueOf(u.id), u.method, u.loginValue, u.passwordValue});
        columns(entriesTable, new String[]{"id", "method", "service", "login", "password"},
                new double[]{40, 70, 230, 230, 260});
        for (EntryRecord r : vault.raw()) {
            entriesTable.getItems().add(new String[]{String.valueOf(r.id), r.method, r.service, r.login, r.password});
        }
        path.setText("Каталог данных: " + db.directory().toAbsolutePath());
    }

    /**
     * Создаёт колонки таблицы строк.
     *
     * @param table  таблица
     * @param names  названия колонок
     * @param widths ширины колонок
     */
    private static void columns(TableView<String[]> table, String[] names, double[] widths) {
        for (int i = 0; i < names.length; i++) {
            final int idx = i;
            TableColumn<String[], String> col = new TableColumn<>(names[i]);
            col.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue()[idx]));
            col.setPrefWidth(widths[i]);
            table.getColumns().add(col);
        }
    }

    /** Закрывает окно. */
    @FXML
    private void onClose() {
        stage.close();
    }
}
