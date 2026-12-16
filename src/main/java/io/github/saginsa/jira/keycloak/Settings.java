package io.github.saginsa.jira.keycloak;

import com.nimbusds.jose.util.JSONObjectUtils;

import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/** Plugin configuration. Stored as one JSON value in Jira's plugin settings (shared by all Data Center nodes). */
public final class Settings {

    public Mode mode = Mode.OFF;
    /** Realm URL, e.g. https://sso.example.com/realms/example */
    public String issuer = "";
    public String clientId = "";
    public String clientSecret = "";
    public String scopes = "openid profile email";
    /** ID token claim that holds the Jira username. */
    public String usernameClaim = "preferred_username";
    public String buttonText = "";
    /** Also handle the Jira Service Management customer portal login. */
    public boolean portal = true;
    /** In AUTO mode, send anonymous visitors of the dashboard straight to Keycloak too. */
    public boolean autoOnDashboard = true;
    /** In AUTO mode, send anonymous visitors of the issue search to Keycloak too. */
    public boolean autoOnSearch = true;
    /** After a Jira logout, also end the Keycloak session. */
    public boolean keycloakLogout = true;
    /** Set Jira's "remember me" cookie after a Keycloak login. */
    public boolean rememberMe = false;
    /** One rule per line: claim = pattern (* is a wildcard). Empty: everybody passes. */
    public String allowRules = "";
    public String denyRules = "";
    /** One rule per line: Header: text. A matching request is not sent to Keycloak (see HeaderRules). */
    public String noRedirectRules = HeaderRules.DEFAULT;

    public boolean isConfigured() {
        return !issuer.isEmpty() && !clientId.isEmpty();
    }

    public String issuerNormalized() {
        String s = issuer.trim();
        while (s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    public String toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", mode.name());
        m.put("issuer", issuer);
        m.put("clientId", clientId);
        m.put("clientSecret", clientSecret);
        m.put("scopes", scopes);
        m.put("usernameClaim", usernameClaim);
        m.put("buttonText", buttonText);
        m.put("portal", portal);
        m.put("autoOnDashboard", autoOnDashboard);
        m.put("autoOnSearch", autoOnSearch);
        m.put("keycloakLogout", keycloakLogout);
        m.put("rememberMe", rememberMe);
        m.put("allowRules", allowRules);
        m.put("denyRules", denyRules);
        m.put("noRedirectRules", noRedirectRules);
        return JSONObjectUtils.toJSONString(m);
    }

    public static Settings fromJson(String json) {
        Settings s = new Settings();
        if (json == null || json.trim().isEmpty()) {
            return s;
        }
        try {
            Map<String, Object> m = JSONObjectUtils.parse(json);
            s.mode = Mode.parse(str(m, "mode", "OFF"));
            s.issuer = str(m, "issuer", s.issuer);
            s.clientId = str(m, "clientId", s.clientId);
            s.clientSecret = str(m, "clientSecret", s.clientSecret);
            s.scopes = str(m, "scopes", s.scopes);
            s.usernameClaim = str(m, "usernameClaim", s.usernameClaim);
            s.buttonText = str(m, "buttonText", s.buttonText);
            s.portal = bool(m, "portal", s.portal);
            s.autoOnDashboard = bool(m, "autoOnDashboard", s.autoOnDashboard);
            // Saved by 1.0.6 or earlier: a Jira open to anonymous visitors has the dashboard redirect off, keep its search open too.
            s.autoOnSearch = bool(m, "autoOnSearch", s.autoOnDashboard);
            s.keycloakLogout = bool(m, "keycloakLogout", s.keycloakLogout);
            s.rememberMe = bool(m, "rememberMe", s.rememberMe);
            s.allowRules = str(m, "allowRules", s.allowRules);
            s.denyRules = str(m, "denyRules", s.denyRules);
            s.noRedirectRules = str(m, "noRedirectRules", s.noRedirectRules);
        } catch (ParseException e) {
            // broken value: start from defaults (plugin stays OFF)
        }
        return s;
    }

    private static String str(Map<String, Object> m, String k, String def) {
        Object v = m.get(k);
        return v == null ? def : v.toString();
    }

    private static boolean bool(Map<String, Object> m, String k, boolean def) {
        Object v = m.get(k);
        return v instanceof Boolean ? (Boolean) v : def;
    }
}
