package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/** Right-click actions in Proxy history, Repeater and the message editors. */
final class Menu implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;
    private final Replayer replayer;
    private final ForgeTab tab;

    Menu(MontoyaApi api, Config config, TokenStore store, Replayer replayer, ForgeTab tab) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.replayer = replayer;
        this.tab = tab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = selection(event);
        if (selected.isEmpty()) {
            return null;
        }
        List<TokenStore.Entry> identities = store.entries();
        List<Component> items = new ArrayList<>();

        JMenu replayAs = new JMenu("JWT Forge: replay as");
        JMenu keepaliveFor = new JMenu("JWT Forge: use as keepalive request for");
        if (identities.isEmpty()) {
            JMenuItem none = new JMenuItem("JWT Forge: no identities learned yet");
            none.setEnabled(false);
            items.add(none);
            return items;
        }
        for (TokenStore.Entry entry : identities) {
            JMenuItem replay = new JMenuItem(label(entry));
            replay.addActionListener(e -> {
                for (HttpRequestResponse rr : selected) {
                    replayer.replayNow(rr, entry);
                }
                tab.log("queued " + selected.size() + " request(s) for replay as " + entry.name()
                        + " (manual, filters bypassed)");
                tab.showReplayTab();
            });
            replayAs.add(replay);

            JMenuItem keepalive = new JMenuItem(label(entry));
            keepalive.addActionListener(e -> {
                HttpRequest request = selected.get(0).request();
                store.noteRefreshRequest(entry.identity, request, true);
                tab.log("keepalive request for " + entry.name() + " set by hand: "
                        + request.method() + " " + Jwt.trim(request.pathWithoutQuery(), 60)
                        + " - tick Keepalive on that row to start it");
            });
            keepaliveFor.add(keepalive);
        }
        items.add(replayAs);
        items.add(keepaliveFor);

        JMenu testAgainst = new JMenu("JWT Forge: test this session against");
        for (TokenStore.Entry entry : identities) {
            JMenuItem item = new JMenuItem(label(entry));
            item.addActionListener(e -> pair(selected.get(0), entry));
            testAgainst.add(item);
        }
        items.add(testAgainst);

        JMenuItem learn = new JMenuItem("JWT Forge: learn tokens from selection");
        learn.addActionListener(e -> {
            int learned = 0;
            for (HttpRequestResponse rr : selected) {
                learned += learn(rr);
            }
            tab.log("learned " + learned + " token(s) from the selection");
        });
        items.add(learn);
        return items;
    }

    /**
     * Sets up the comparison in one action: the session the selected request belongs to
     * becomes the subject under test, and the chosen identity the role it is replayed as.
     */
    private void pair(HttpRequestResponse selection, TokenStore.Entry attacker) {
        TokenStore.Entry subject = null;
        if (selection.request() != null) {
            for (String raw : Jwt.scan(Rewriter.harvestable(selection.request()))) {
                Jwt jwt = Jwt.parse(raw);
                if (jwt == null) {
                    continue;
                }
                TokenStore.Entry found = store.get(jwt.identity(config.volatileClaims()));
                if (found != null && !found.identity.equals(attacker.identity)) {
                    subject = found;
                    break;
                }
            }
        }
        if (subject == null) {
            tab.log("cannot set up the test: the selected request carries no token belonging to "
                    + "a known identity other than " + attacker.name());
            return;
        }
        for (TokenStore.Entry e : store.entries()) {
            e.testSubject = e.identity.equals(subject.identity);
            e.replayAs = e.identity.equals(attacker.identity);
        }
        tab.log("access control test set up: testing " + subject.name() + ", replaying as "
                + attacker.name()
                + (config.replayEnabled ? "" : " - shadow replay itself is still disabled"));
        tab.showReplayTab();
    }

    private String label(TokenStore.Entry entry) {
        Long left = entry.jwt == null ? null : entry.jwt.secondsLeft();
        String ttl = left == null ? "" : left >= 0 ? "  [" + left + "s left]" : "  [EXPIRED]";
        return Jwt.trim(entry.name(), 60) + ttl;
    }

    private int learn(HttpRequestResponse rr) {
        int count = 0;
        StringBuilder text = new StringBuilder();
        if (rr.request() != null) {
            text.append(Rewriter.harvestable(rr.request())).append('\n');
        }
        if (rr.hasResponse()) {
            text.append(rr.response().toString());
        }
        for (String raw : Jwt.scan(text.toString())) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt != null) {
                store.observe(jwt, jwt.identity(config.volatileClaims()), "manual");
                count++;
            }
        }
        return count;
    }

    private static List<HttpRequestResponse> selection(ContextMenuEvent event) {
        List<HttpRequestResponse> out = new ArrayList<>(event.selectedRequestResponses());
        if (out.isEmpty() && event.messageEditorRequestResponse().isPresent()) {
            out.add(event.messageEditorRequestResponse().get().requestResponse());
        }
        return out;
    }
}
