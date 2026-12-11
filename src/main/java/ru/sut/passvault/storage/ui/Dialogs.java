package ru.sut.passvault.ui;

import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.layout.Region;
import javafx.stage.Window;

/** Стандартные окна сообщений. */
final class Dialogs {
    /** Служебный класс: экземпляры не создаются. */
    private Dialogs() {
    }

    /**
     * Создаёт окно сообщения.
     *
     * @param type    тип сообщения
     * @param owner   родительское окно или {@code null}
     * @param title   заголовок
     * @param message текст
     * @return настроенное окно
     */
    private static Alert alert(Alert.AlertType type, Window owner, String title, String message) {
        Alert a = new Alert(type, message, type == Alert.AlertType.CONFIRMATION
                ? new ButtonType[]{ButtonType.YES, ButtonType.NO} : new ButtonType[]{ButtonType.OK});
        if (owner != null) a.initOwner(owner);
        a.setTitle(title);
        a.setHeaderText(null);
        // Длинные сообщения переносятся, а не обрезаются многоточием
        a.getDialogPane().setPrefWidth(480);
        a.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        return a;
    }

    /**
     * Показывает сообщение об ошибке.
     *
     * @param owner   родительское окно или {@code null}
     * @param title   заголовок
     * @param message текст
     */
    static void error(Window owner, String title, String message) {
        alert(Alert.AlertType.ERROR, owner, title, message).showAndWait();
    }

    /**
     * Показывает информационное сообщение.
     *
     * @param owner   родительское окно
     * @param title   заголовок
     * @param message текст
     */
    static void info(Window owner, String title, String message) {
        alert(Alert.AlertType.INFORMATION, owner, title, message).showAndWait();
    }

    /**
     * Запрашивает подтверждение.
     *
     * @param owner   родительское окно
     * @param title   заголовок
     * @param message вопрос
     * @return {@code true}, если пользователь нажал «Да»
     */
    static boolean confirm(Window owner, String title, String message) {
        return alert(Alert.AlertType.CONFIRMATION, owner, title, message)
                .showAndWait().filter(b -> b == ButtonType.YES).isPresent();
    }
}
