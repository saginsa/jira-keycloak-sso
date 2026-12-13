package io.github.saginsa.jira.keycloak;

/** How the plugin treats the login page. */
public enum Mode {
    /** Plugin does nothing: the standard Jira login form. */
    OFF,
    /** A "Sign in with Keycloak" button is shown above the standard login form. */
    BUTTON,
    /** The login page sends the user straight to Keycloak; the form stays reachable with ?direct=1. */
    AUTO;

    public static Mode parse(String s) {
        if (s != null) {
            for (Mode m : values()) {
                if (m.name().equalsIgnoreCase(s.trim())) {
                    return m;
                }
            }
        }
        return OFF;
    }
}
