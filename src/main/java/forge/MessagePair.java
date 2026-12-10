package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.SwingConstants;
import java.awt.BorderLayout;
import java.awt.CardLayout;

/**
 * One request and its response, shown in Burp's own read-only message editors.
 *
 * <p>Using Burp's editors rather than a text area is what gives pretty-printing, the
 * Inspector, Ctrl-F search and the raw/hex views for free, and it keeps long responses out
 * of a scrolling wall of text. The editors are built once and refilled, because creating
 * them is not cheap.
 */
final class MessagePair extends JPanel {

    private static final String EMPTY = "empty";
    private static final String MESSAGE = "message";

    private final CardLayout cards = new CardLayout();
    private final JLabel placeholder = new JLabel("", SwingConstants.CENTER);
    private final HttpRequestEditor requestEditor;
    private final HttpResponseEditor responseEditor;

    MessagePair(MontoyaApi api, boolean withResponse) {
        super();
        setLayout(cards);

        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = withResponse
                ? api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY)
                : null;

        JPanel message = new JPanel(new BorderLayout());
        if (responseEditor == null) {
            message.add(requestEditor.uiComponent(), BorderLayout.CENTER);
        } else {
            JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                    requestEditor.uiComponent(), responseEditor.uiComponent());
            split.setResizeWeight(0.5);
            message.add(split, BorderLayout.CENTER);
        }

        JPanel empty = new JPanel(new BorderLayout());
        placeholder.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        empty.add(placeholder, BorderLayout.CENTER);

        add(empty, EMPTY);
        add(message, MESSAGE);
        cards.show(this, EMPTY);
    }

    /**
     * @param search a value to pre-load into the response editor's search box, so a leaked
     *               identifier is already highlighted when the tab is opened
     */
    void set(HttpRequestResponse pair, String search) {
        if (pair == null || pair.request() == null) {
            clear("Nothing was recorded for this message.");
            return;
        }
        requestEditor.setRequest(pair.request());
        if (responseEditor != null) {
            if (pair.hasResponse()) {
                responseEditor.setResponse(pair.response());
                responseEditor.setSearchExpression(search == null ? "" : search);
            } else {
                responseEditor.setSearchExpression("");
            }
        }
        cards.show(this, MESSAGE);
    }

    void setRequest(burp.api.montoya.http.message.requests.HttpRequest request, String reason) {
        if (request == null) {
            clear(reason);
            return;
        }
        requestEditor.setRequest(request);
        cards.show(this, MESSAGE);
    }

    void clear(String reason) {
        placeholder.setText(reason == null ? "" : reason);
        cards.show(this, EMPTY);
    }
}
