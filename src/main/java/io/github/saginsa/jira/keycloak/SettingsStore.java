package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.config.util.JiraHome;
import com.atlassian.sal.api.pluginsettings.PluginSettings;
import com.atlassian.sal.api.pluginsettings.PluginSettingsFactory;

import java.io.File;

/** Reads and writes {@link Settings}; knows about the emergency switch. */
public final class SettingsStore {

    private static final String KEY = "io.github.saginsa.jira-keycloak-sso.settings";
    /** Emergency switch: -Dkeycloak.sso.disabled=true or this file in the Jira home directory. */
    public static final String DISABLE_PROPERTY = "keycloak.sso.disabled";
    public static final String DISABLE_FILE = "keycloak-sso.disabled";

    /** Accept a plain http Keycloak address on the settings page (a closed network, a test stand). */
    private static final String ALLOW_HTTP_PROPERTY = "keycloak.sso.allow.http";

    private SettingsStore() {
    }

    private static PluginSettings ps() {
        PluginSettingsFactory f = ComponentAccessor.getOSGiComponentInstanceOfType(PluginSettingsFactory.class);
        return f.createGlobalSettings();
    }

    public static Settings load() {
        Object v = ps().get(KEY);
        Settings s = Settings.fromJson(v == null ? null : v.toString());
        SecretFile.apply(s);
        return s;
    }

    public static void save(Settings s) {
        ps().put(KEY, s.toJson());
    }

    /** Settings that are in effect right now: OFF when the emergency switch is on or nothing is configured. */
    public static Settings effective() {
        Settings s = load();
        if (emergencyDisabled() || !s.isConfigured()) {
            s.mode = Mode.OFF;
        }
        return s;
    }

    static boolean httpAllowed() {
        return Boolean.getBoolean(ALLOW_HTTP_PROPERTY);
    }

    public static boolean emergencyDisabled() {
        if (Boolean.getBoolean(DISABLE_PROPERTY)) {
            return true;
        }
        try {
            JiraHome home = ComponentAccessor.getComponent(JiraHome.class);
            return home != null && new File(home.getHome(), DISABLE_FILE).exists();
        } catch (RuntimeException e) {
            return false;
        }
    }
}
