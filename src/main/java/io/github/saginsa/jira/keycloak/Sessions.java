package io.github.saginsa.jira.keycloak;

import javax.servlet.http.HttpSession;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Jira sessions opened through Keycloak, by Keycloak session id (sid) and by subject (sub), so that a back-channel
 * logout from Keycloak can end them. In memory of this node only: Jira Server, or a Data Center cluster where
 * Keycloak's call reaches the node that holds the session. Sessions opened before a plugin update are not known.
 * Weak references: a session that Tomcat dropped is not kept alive here.
 */
final class Sessions {

    private static final Map<String, List<WeakReference<HttpSession>>> BY_KEY = new ConcurrentHashMap<>();
    private static final int PRUNE_EVERY = 200;
    private static int puts;

    private Sessions() {
    }

    static void register(String sid, String sub, HttpSession session) {
        add("sid:" + sid, session);
        add("sub:" + sub, session);
        boolean prune;
        synchronized (Sessions.class) {
            prune = ++puts % PRUNE_EVERY == 0;
        }
        if (prune) {
            prune();
        }
    }

    private static void add(String key, HttpSession session) {
        if (key.endsWith(":null") || key.endsWith(":")) {
            return;
        }
        BY_KEY.compute(key, (k, list) -> {
            List<WeakReference<HttpSession>> l = list == null ? new ArrayList<>() : new ArrayList<>(list);
            l.removeIf(r -> r.get() == null || r.get() == session);
            l.add(new WeakReference<>(session));
            return l;
        });
    }

    /** Ends the Jira sessions of this Keycloak session (sid) or, without sid, of this user (sub). Returns how many. */
    static int logout(String sid, String sub) {
        List<WeakReference<HttpSession>> l = sid != null && !sid.isEmpty()
                ? BY_KEY.remove("sid:" + sid)
                : (sub != null && !sub.isEmpty() ? BY_KEY.remove("sub:" + sub) : null);
        int n = 0;
        if (l != null) {
            for (WeakReference<HttpSession> r : l) {
                HttpSession s = r.get();
                if (s == null) {
                    continue;
                }
                try {
                    s.invalidate();
                    n++;
                } catch (IllegalStateException alreadyGone) {
                    // the user logged out or the session expired in the meantime
                }
            }
        }
        return n;
    }

    private static void prune() {
        for (Iterator<Map.Entry<String, List<WeakReference<HttpSession>>>> it = BY_KEY.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, List<WeakReference<HttpSession>>> e = it.next();
            BY_KEY.computeIfPresent(e.getKey(), (k, list) -> {
                List<WeakReference<HttpSession>> l = new ArrayList<>(list);
                l.removeIf(r -> {
                    HttpSession s = r.get();
                    if (s == null) {
                        return true;
                    }
                    try {
                        s.getCreationTime();
                        return false;
                    } catch (IllegalStateException invalid) {
                        return true;
                    }
                });
                return l.isEmpty() ? null : l;
            });
        }
    }
}
