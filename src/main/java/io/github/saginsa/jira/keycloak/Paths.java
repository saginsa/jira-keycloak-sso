package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.config.properties.APKeys;

import javax.servlet.http.HttpServletRequest;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Where things are and where to send the user back. All "return paths" are relative to the context path. */
public final class Paths {

    public static final String SERVLET = "/plugins/servlet/keycloak";
    public static final String LOGIN = SERVLET + "/login";
    public static final String CALLBACK = SERVLET + "/callback";
    public static final String BACKCHANNEL_LOGOUT = SERVLET + "/backchannel-logout";
    public static final String ADMIN = SERVLET + "/admin";
    public static final String LOGGED_OUT = SERVLET + "/loggedout";
    public static final String PORTAL_PREFIX = "/servicedesk/customer/";
    private static final Pattern PORTAL_LOGIN = Pattern.compile("^/servicedesk/customer/(?:portal/([^/]+)/)?user/login/?$");

    private Paths() {
    }

    public static String baseUrl() {
        String b = ComponentAccessor.getApplicationProperties().getString(APKeys.JIRA_BASEURL);
        if (b == null) {
            b = "";
        }
        while (b.endsWith("/")) {
            b = b.substring(0, b.length() - 1);
        }
        return b;
    }

    public static String callbackUrl() {
        return baseUrl() + CALLBACK;
    }

    /** Path of the request without the context path. */
    public static String pathOf(HttpServletRequest req) {
        String uri = req.getRequestURI();
        String ctx = req.getContextPath();
        if (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) {
            uri = uri.substring(ctx.length());
        }
        return uri.isEmpty() ? "/" : uri;
    }

    public static boolean isPortalLogin(String path) {
        return PORTAL_LOGIN.matcher(path).matches();
    }

    /** The issue navigator; /secure/IssueNavigator.jspa redirects to it. */
    public static boolean isIssueSearch(String path) {
        return "/issues/".equals(path) || "/issues".equals(path);
    }

    /** Where to go after login, from a login page address (path + parameters). */
    public static String returnFromLoginPage(String path, Map<String, String> params) {
        Matcher m = PORTAL_LOGIN.matcher(path);
        if (m.matches()) {
            String dest = params.get("destination");
            if (dest != null && !dest.isEmpty()) {
                dest = ownRelative(dest);
                return safe(dest.startsWith("/") ? dest : PORTAL_PREFIX + dest);
            }
            if (m.group(1) != null) {
                return safe(PORTAL_PREFIX + "portal/" + m.group(1));
            }
            return PORTAL_PREFIX + "portals";
        }
        String dest = params.get("os_destination");
        if (dest != null && !dest.isEmpty()) {
            dest = ownRelative(dest);
            return safe(dest.startsWith("/") ? dest : "/" + dest);
        }
        if ("/login.jsp".equals(path) || "/secure/Dashboard.jspa".equals(path) || "/".equals(path)) {
            return "/";
        }
        return safe(path);
    }

    /** Same as {@link #returnFromLoginPage(String, Map)} for a "path?query" string sent by the button script. */
    public static String returnFromPageString(String page) {
        if (page == null || page.isEmpty()) {
            return "/";
        }
        String path = page;
        String query = "";
        int q = page.indexOf('?');
        if (q >= 0) {
            path = page.substring(0, q);
            query = page.substring(q + 1);
        }
        int h = query.indexOf('#');
        if (h >= 0) {
            query = query.substring(0, h);
        }
        return returnFromLoginPage(path, parseQuery(query));
    }

    public static Map<String, String> parseQuery(String query) {
        Map<String, String> m = new HashMap<>();
        if (query == null) {
            return m;
        }
        for (String kv : query.split("&")) {
            if (kv.isEmpty()) {
                continue;
            }
            int eq = kv.indexOf('=');
            String k = eq < 0 ? kv : kv.substring(0, eq);
            String v = eq < 0 ? "" : kv.substring(eq + 1);
            try {
                m.putIfAbsent(URLDecoder.decode(k, "UTF-8"), URLDecoder.decode(v, "UTF-8"));
            } catch (UnsupportedEncodingException | IllegalArgumentException e) {
                // skip broken parameter
            }
        }
        return m;
    }

    public static Map<String, String> params(HttpServletRequest req) {
        Map<String, String> m = new HashMap<>();
        for (Map.Entry<String, String[]> e : req.getParameterMap().entrySet()) {
            if (e.getValue() != null && e.getValue().length > 0) {
                m.put(e.getKey(), e.getValue()[0]);
            }
        }
        return m;
    }

    private static final Pattern ABSOLUTE = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*:.*", Pattern.DOTALL);

    /**
     * Jira sometimes puts a full address into os_destination ("https://jira.example.com/browse/X-1").
     * An address of this Jira becomes a context-relative path; any other absolute address becomes "/".
     */
    static String ownRelative(String dest) {
        if (!ABSOLUTE.matcher(dest).matches()) {
            return dest;
        }
        return stripBase(dest, baseUrl());
    }

    static String stripBase(String dest, String base) {
        if (base == null || base.isEmpty() || dest.length() < base.length() || !dest.regionMatches(true, 0, base, 0, base.length())) {
            return "/";
        }
        String rest = dest.substring(base.length());
        if (rest.isEmpty()) {
            return "/";
        }
        char c = rest.charAt(0);
        if (c == '/') {
            return rest;
        }
        return c == '?' || c == '#' ? "/" + rest : "/";
    }

    /** A context-relative path we are willing to redirect to, or "/" when it looks unsafe. */
    public static String safe(String p) {
        if (p == null || p.isEmpty() || p.length() > 4000) {
            return "/";
        }
        if (!p.startsWith("/") || p.startsWith("//") || p.startsWith("/\\") || p.contains("\\")) {
            return "/";
        }
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                return "/";
            }
        }
        // Neither REST answers nor the bare servlet address (old SSO plugins' "/plugins/servlet?state=...") are pages to land on.
        if (p.startsWith("/rest/") || p.equals("/plugins/servlet") || p.startsWith("/plugins/servlet?")) {
            return "/";
        }
        if (ABSOLUTE.matcher(p.substring(1)).matches()) {
            return "/";
        }
        if (p.startsWith(LOGIN) || p.startsWith(CALLBACK) || p.equals("/login.jsp") || p.startsWith("/login.jsp?") || isPortalLogin(p)) {
            return "/";
        }
        return p;
    }

    /**
     * The address of a page for the Location header. A return path arrives decoded, and Tomcat silently drops a header
     * with letters outside Latin-1: the user got an empty page instead of an attachment with a Cyrillic name.
     * Escapes that are already there stay as they are.
     */
    public static String location(String ctx, String returnPath) {
        StringBuilder sb = new StringBuilder(ctx);
        byte[] bytes = returnPath.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            char c = (char) (bytes[i] & 0xff);
            boolean escape = c == '%' && i + 2 < bytes.length
                    && Character.digit(bytes[i + 1], 16) >= 0 && Character.digit(bytes[i + 2], 16) >= 0;
            if (c == '%' && !escape || c <= 0x20 || c >= 0x7f || "\"<>\\^`{|}".indexOf(c) >= 0) {
                sb.append(String.format("%%%02X", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** The standard login form for one visit (with the skip cookie), without remembering "direct" for 15 minutes. */
    public static String formLogin(String ctx, String returnPath) {
        return directLogin(ctx, returnPath).replaceFirst("\\?direct=1&?", "?").replaceFirst("\\?$", "");
    }

    /** Address of the standard login form that bypasses the automatic redirect. */
    public static String directLogin(String ctx, String returnPath) {
        String r = returnPath == null ? "/" : returnPath;
        if (r.startsWith(PORTAL_PREFIX)) {
            String dest = r.substring(PORTAL_PREFIX.length());
            return ctx + PORTAL_PREFIX + "user/login?direct=1" + (dest.isEmpty() ? "" : "&destination=" + Oidc.enc(dest));
        }
        return ctx + "/login.jsp?direct=1" + ("/".equals(r) ? "" : "&os_destination=" + Oidc.enc(r));
    }
}
