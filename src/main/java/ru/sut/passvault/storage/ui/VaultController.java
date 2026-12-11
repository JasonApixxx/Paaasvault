package ru.sut.passvault.ui;

import javafx.animation.PauseTransition;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.stage.Stage;
import javafx.util.Duration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.passvault.service.Entry;
import ru.sut.passvault.service.Session;
import ru.sut.passvault.service.ValidationException;
import ru.sut.passvault.service.VaultService;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;

/** Контроллер экрана хранилища (vault.fxml). */
public class VaultController {
    /** Через сколько очищается буфер обмена после копирования пароля. */
    static final Duration CLIPBOARD_CLEAR = Duration.seconds(20);

    /** Журнал событий. */
    private static final Logger log = LogManager.getLogger(VaultController.class);

    /** Имя пользователя и способ хранения учётных данных. */
    @FXML
    private Label userLabel;
    /** Поле поиска. */
    @FXML
    private TextField search;
    /** Таблица записей. */
    @FXML
    private TableView<Entry> table;
    /** Колонка «Сервис». */
    @FXML
    private TableColumn<Entry, String> serviceCol;
    /** Колонка «Логин». */
    @FXML
    private TableColumn<Entry, String> loginCol;
    /** Колонка «Пароль». */
    @FXML
    private TableColumn<Entry, String> passwordCol;
    /** Колонка «Хранение». */
    @FXML
    private TableColumn<Entry, String> methodCol;
    /** Колонка «Изменено». */
    @FXML
    private TableColumn<Entry, String> updatedCol;
    /** Строка состояния. */
    @FXML
    private Label status;

    /** Контекст приложения. */
    private AppContext ctx;
    /** Сервис записей. */
    private VaultService vault;
    /** Текущий сеанс. */
    private Session session;
    /** Все записи пользователя. */
    private final ObservableList<Entry> entries = FXCollections.observableArrayList();
    /** Записи, отфильтрованные по строке поиска. */
    private final FilteredList<Entry> filtered = new FilteredList<>(entries);
    /** Номера записей с открытым паролем. */
    private final Set<Integer> revealed = new HashSet<>();

    /** Создаёт контроллер (вызывается FXMLLoader). */
    public VaultController() {
    }

    /**
     * Передаёт контроллеру контекст и загружает записи.
     *
     * @param ctx     контекст приложения
     * @param session сеанс пользователя
     */
    void init(AppContext ctx, Session session) {
        this.ctx = ctx;
        this.session = session;
        this.vault = new VaultService(ctx.db(), ctx.keys(), session);
        bind(serviceCol, Entry::service);
        bind(loginCol, Entry::login);
        bind(passwordCol, e -> e.hashed() ? VaultService.HASHED
                : revealed.contains(e.id()) ? e.password() : "••••••••••");
        bind(methodCol, e -> vault.methods().get(e.method()).title());
        bind(updatedCol, Entry::updatedAt);
        table.setItems(filtered);
        table.setRowFactory(tv -> {
            TableRow<Entry> row = new TableRow<>();
            row.setOnMouseClicked(ev -> {
                if (ev.getClickCount() == 2 && !row.isEmpty()) onEdit();
            });
            return row;
        });
        search.textProperty().addListener((obs, old, text) -> applyFilter());
        updateHeader();
        refresh();
    }

    /**
     * Связывает колонку таблицы с функцией получения значения.
     *
     * @param col    колонка
     * @param getter функция, возвращающая текст ячейки
     */
    private static void bind(TableColumn<Entry, String> col, Function<Entry, String> getter) {
        col.setCellValueFactory(c -> new ReadOnlyStringWrapper(getter.apply(c.getValue())));
    }

    /** Обновляет заголовок с именем пользователя. */
    private void updateHeader() {
        userLabel.setText("Пользователь: " + session.login() + "   (учётные данные: "
                + ctx.auth().methods().get(session.method()).title() + ")");
    }

    /** Перечитывает записи из базы, сохраняя выделение. */
    private void refresh() {
        Entry selected = table.getSelectionModel().getSelectedItem();
        entries.setAll(vault.list());
        applyFilter();
        if (selected != null) {
            filtered.stream().filter(e -> e.id() == selected.id()).findFirst()
                    .ifPresent(e -> table.getSelectionModel().select(e));
        }
    }

    /** Применяет строку поиска к таблице. */
    private void applyFilter() {
        String q = search.getText() == null ? "" : search.getText().trim().toLowerCase(Locale.ROOT);
        filtered.setPredicate(e -> q.isEmpty() || e.service().toLowerCase(Locale.ROOT).contains(q)
                || e.login().toLowerCase(Locale.ROOT).contains(q));
        status.setText("Записей: " + filtered.size() + " из " + entries.size());
    }

    /**
     * Выбранная запись.
     *
     * @return запись или {@code null} (с подсказкой пользователю), если ничего не выбрано
     */
    private Entry selected() {
        Entry e = table.getSelectionModel().getSelectedItem();
        if (e == null) Dialogs.info(ctx.stage(), "PassVault", "Выберите запись в таблице");
        return e;
    }

    /**
     * Открывает окно записи.
     *
     * @param entry редактируемая запись или {@code null} для новой
     */
    private void openEntry(Entry entry) {
        AppContext.View<EntryController> v = ctx.load("entry");
        Stage d = ctx.dialog(v, entry == null ? "Новая запись" : "Изменение записи");
        v.controller().init(vault, entry, d);
        d.showAndWait();
        if (v.controller().saved()) refresh();
    }

    /** Добавляет запись. */
    @FXML
    private void onAdd() {
        openEntry(null);
    }

    /** Изменяет выбранную запись. */
    @FXML
    private void onEdit() {
        Entry e = selected();
        if (e != null && !e.damaged()) openEntry(e);
    }

    /** Удаляет выбранную запись после подтверждения. */
    @FXML
    private void onDelete() {
        Entry e = selected();
        if (e == null || !Dialogs.confirm(ctx.stage(), "Удаление", "Удалить запись «" + e.service() + "»?")) {
            return;
        }
        try {
            vault.delete(e.id());
            revealed.remove(e.id());
            refresh();
        } catch (ValidationException ex) {
            Dialogs.error(ctx.stage(), "Ошибка", ex.getMessage());
        }
    }

    /** Показывает или скрывает пароль выбранной записи. */
    @FXML
    private void onToggle() {
        Entry e = selected();
        if (e == null) return;
        if (e.hashed()) {
            Dialogs.info(ctx.stage(), "PassVault", "Пароль хранится в виде хеша и не восстанавливается. "
                    + "Его можно только проверить (кнопка «Проверить»)");
            return;
        }
        if (!revealed.remove(e.id())) revealed.add(e.id());
        table.refresh();
    }

    /** Проверяет пароль выбранной записи, хранящегося в виде хеша. */
    @FXML
    private void onVerify() {
        Entry e = selected();
        if (e == null) return;
        if (!e.hashed()) {
            Dialogs.info(ctx.stage(), "PassVault", "Проверка нужна только для записей со способом «MD5» или «Хеш с солью»");
            return;
        }
        TextInputDialog dlg = new TextInputDialog();
        dlg.initOwner(ctx.stage());
        dlg.setTitle("Проверка пароля");
        dlg.setHeaderText("Сервис «" + e.service() + "»");
        dlg.setContentText("Пароль:");
        dlg.showAndWait().ifPresent(value -> {
            try {
                boolean ok = vault.verify(e.id(), true, value);
                if (ok) Dialogs.info(ctx.stage(), "Проверка", "Пароль верный");
                else Dialogs.error(ctx.stage(), "Проверка", "Пароль неверный");
            } catch (ValidationException ex) {
                Dialogs.error(ctx.stage(), "Ошибка", ex.getMessage());
            }
        });
    }

    /** Копирует пароль в буфер обмена и очищает буфер через 20 секунд. */
    @FXML
    private void onCopy() {
        Entry e = selected();
        if (e == null) return;
        if (e.hashed()) {
            Dialogs.info(ctx.stage(), "PassVault", "Пароль хранится в виде хеша, скопировать его нельзя");
            return;
        }
        Clipboard cb = Clipboard.getSystemClipboard();
        ClipboardContent content = new ClipboardContent();
        content.putString(e.password());
        cb.setContent(content);
        status.setText("Пароль «" + e.service() + "» скопирован. Буфер обмена будет очищен через 20 с");
        PauseTransition clear = new PauseTransition(CLIPBOARD_CLEAR);
        clear.setOnFinished(ev -> {
            if (e.password().equals(cb.getString())) {
                ClipboardContent empty = new ClipboardContent();
                empty.putString("");
                cb.setContent(empty);
                log.debug("Буфер обмена очищен");
            }
        });
        clear.play();
    }

    /** Открывает окно «Содержимое базы данных». */
    @FXML
    private void onRaw() {
        AppContext.View<RawViewController> v = ctx.load("rawview");
        Stage d = ctx.dialog(v, "Содержимое базы данных");
        d.setResizable(true);
        v.controller().init(ctx.db(), vault, session, d);
        d.showAndWait();
    }

    /** Открывает настройки учётной записи. */
    @FXML
    private void onSettings() {
        AppContext.View<SettingsController> v = ctx.load("settings");
        Stage d = ctx.dialog(v, "Настройки учётной записи");
        v.controller().init(ctx.auth(), session, d);
        d.showAndWait();
        SettingsController c = v.controller();
        if (c.accountDeleted()) {
            ctx.showLogin("Учётная запись удалена");
        } else if (c.result() != null) {
            session = c.result();
            vault.setSession(session);
            updateHeader();
        }
    }

    /** Выходит из учётной записи. */
    @FXML
    private void onLogout() {
        log.info("Пользователь id={} вышел из приложения", session.userId());
        ctx.showLogin(null);
    }
}
