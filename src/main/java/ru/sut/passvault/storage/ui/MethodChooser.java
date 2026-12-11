package ru.sut.passvault.ui;

import javafx.scene.control.Label;
import javafx.scene.control.RadioButton;
import javafx.scene.control.Toggle;
import javafx.scene.control.ToggleGroup;
import javafx.scene.layout.VBox;
import ru.sut.passvault.crypto.StorageMethod;

import java.util.List;

/**
 * Элемент выбора способа хранения: группа переключателей с пояснениями.
 * Используется в FXML как {@code <MethodChooser title="..."/>}.
 */
public class MethodChooser extends VBox {
    /** Группа переключателей. */
    private final ToggleGroup group = new ToggleGroup();
    /** Заголовок группы. */
    private final Label titleLabel = new Label();

    /** Создаёт пустой элемент; способы задаются методом {@link #setMethods}. */
    public MethodChooser() {
        getStyleClass().add("method-chooser");
        titleLabel.getStyleClass().add("chooser-title");
        getChildren().add(titleLabel);
    }

    /**
     * Заголовок группы.
     *
     * @return текст заголовка
     */
    public String getTitle() {
        return titleLabel.getText();
    }

    /**
     * Задаёт заголовок группы.
     *
     * @param title текст заголовка
     */
    public void setTitle(String title) {
        titleLabel.setText(title);
    }

    /**
     * Заполняет список способов.
     *
     * @param methods способы хранения
     * @param current код способа, выбранного по умолчанию
     */
    public void setMethods(List<StorageMethod> methods, String current) {
        getChildren().retainAll(titleLabel);
        group.getToggles().clear();
        for (StorageMethod m : methods) {
            RadioButton rb = new RadioButton(m.title());
            rb.setUserData(m.code());
            rb.setToggleGroup(group);
            rb.setSelected(m.code().equals(current));
            Label hint = new Label(m.description());
            hint.getStyleClass().add("hint");
            VBox item = new VBox(1, rb, hint);
            item.getStyleClass().add("method-item");
            getChildren().add(item);
        }
    }

    /**
     * Выбранный способ.
     *
     * @return код способа или {@code null}, если ничего не выбрано
     */
    public String getSelected() {
        Toggle t = group.getSelectedToggle();
        return t == null ? null : (String) t.getUserData();
    }
}
