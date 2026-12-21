package io.github.saginsa.jira.keycloak;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The OAuth "state": a random value plus the return path and a retry flag.
 * The random part ties the answer to the sign-in kept in the browser's cookie. The return path rides along so that a
 * sign-in finished in another session (an Office application that followed the redirects itself and handed the
 * Keycloak address to the browser, a browser tab whose session changed meanwhile) still lands where the user was going.
 * The return path goes through {@link Paths#safe(String)} when read back, like any other return path from a request.
 */
public final class State {

    /** Longer return paths are not carried in the state but kept in the session, see {@link Pending}. */
    private static final int MAX_RETURN = 1500;

    private State() {
    }

    /** Does the return path fit into the state? */
    static boolean carries(String returnPath) {
        return returnPath == null || returnPath.length() <= MAX_RETURN;
    }

    public static String create(String returnPath, boolean retry) {
        String r = returnPath == null || !carries(returnPath) ? "/" : returnPath;
        return Oidc.random(24) + "." + (retry ? "r" : "n")
                + Base64.getUrlEncoder().withoutPadding().encodeToString(r.getBytes(StandardCharsets.UTF_8));
    }

    /** The return path carried in the state, or "/" when there is none. */
    public static String returnPath(String state) {
        int dot = state == null ? -1 : state.indexOf('.');
        if (dot < 0 || state.length() < dot + 2 || state.length() > 4 * MAX_RETURN) {
            return "/";
        }
        try {
            return Paths.safe(new String(Base64.getUrlDecoder().decode(state.substring(dot + 2)), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return "/";
        }
    }

    /** True when this sign-in was itself started again after a failed one: do not start it once more. */
    public static boolean isRetry(String state) {
        int dot = state == null ? -1 : state.indexOf('.');
        return dot >= 0 && state.length() > dot + 1 && state.charAt(dot + 1) == 'r';
    }
}
