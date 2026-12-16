package io.github.saginsa.jira.keycloak;

import com.nimbusds.jose.util.JSONObjectUtils;

import java.net.URI;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/** Plugin configuration. Stored as one JSON value in Jira's plugin settings (shared by all Data Center nodes). */
public final class Settings {

    public Mode mode = Mode.OFF;
    /** Realm URL, e.g. https://sso.example.com/realms/example */
    public String issuer = "";
    public String clientId = "";
    public String clientSecret = "";
    /** Path of the file the secret came from, null when it is the saved one. See {@link SecretFile}. */
    public String secretFile;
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
        return normalized(issuer);
    }

    private static String normalized(String issuer) {
        String s = issuer.trim();
        while (s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    /**
     * What is wrong with a new Keycloak address: the key of the message, or null. The client secret and the tokens go
     * there, so it must be https; plain http is for this machine only, or with -Dkeycloak.sso.allow.http=true.
     */
    static String addressProblem(String issuer, boolean httpAllowed) {
        URI u;
        try {
            u = new URI(issuer);
        } catch (URISyntaxException e) {
            return "kcsso.admin.issuer.bad";
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (u.getHost() == null || u.getRawUserInfo() != null || u.getRawQuery() != null || u.getRawFragment() != null
                || !("https".equals(scheme) || "http".equals(scheme))) {
            return "kcsso.admin.issuer.bad";
        }
        boolean thisMachine = "localhost".equalsIgnoreCase(u.getHost()) || "127.0.0.1".equals(u.getHost()) || "[::1]".equals(u.getHost());
        return "https".equals(scheme) || httpAllowed || thisMachine ? null : "kcsso.admin.issuer.http";
    }

    /** One changed setting for the audit log. The secret is described, its value is never here. */
    static final class Change {
        final String field;
        /** Key of the field's name on the settings page. */
        final String label;
        final String from;
        final String to;

        Change(String field, String label, String from, String to) {
            this.field = field;
            this.label = label;
            this.from = from;
            this.to = to;
        }
    }

    static List<Change> changes(Settings old, Settings now) {
        List<Change> l = new ArrayList<>();
        Map<String, Object> was = old.toMap();
        for (Map.Entry<String, Object> e : now.toMap().entrySet()) {
            String field = e.getKey();
            if ("clientSecret".equals(field)) {
                if (!Objects.equals(old.secretFile, now.secretFile) || !old.clientSecret.equals(now.clientSecret)) {
                    boolean another = old.hasSavedSecret() && now.hasSavedSecret();
                    l.add(new Change(field, "kcsso.admin.clientSecret", old.secretState(), another ? "(new value)" : now.secretState()));
                }
                continue;
            }
            String from = String.valueOf(was.get(field));
            String to = String.valueOf(e.getValue());
            if (!from.equals(to)) {
                l.add(new Change(field, label(field), from, to));
            }
        }
        return l;
    }

    private static String label(String field) {
        switch (field) {
            case "allowRules":
                return "kcsso.admin.allow";
            case "denyRules":
                return "kcsso.admin.deny";
            case "noRedirectRules":
                return "kcsso.admin.noredirect";
            default:
                return "kcsso.admin." + field;
        }
    }

    boolean hasSavedSecret() {
        return secretFile == null && !clientSecret.isEmpty();
    }

    private String secretState() {
        return secretFile != null ? "(from a file)" : clientSecret.isEmpty() ? "(not set)" : "(set)";
    }

    public String toJson() {
        return JSONObjectUtils.toJSONString(toMap());
    }

    private Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", mode.name());
        m.put("issuer", issuer);
        m.put("clientId", clientId);
        m.put("clientSecret", secretFile == null ? clientSecret : ""); // a secret from a file stays out of the database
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
        return m;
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
