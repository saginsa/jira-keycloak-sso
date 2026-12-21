package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.util.I18nHelper;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.regex.Pattern;

/** Small helpers: texts, HTML escaping, cookies, simple decorated pages. */
public final class Web {

    public static final String COOKIE_DIRECT = "kcsso_direct";
    public static final String COOKIE_SKIP = "kcsso_skip";
    /** Key of a background logout waiting for the next login page, see {@link LogoutHandoff}. */
    public static final String COOKIE_LOGOUT = "kcsso_logout";

    private static final Pattern COOKIE_CHARS = Pattern.compile("[A-Za-z0-9_-]*");

    private Web() {
    }

    public static String t(String key, Object... args) {
        I18nHelper i18n = ComponentAccessor.getJiraAuthenticationContext().getI18nHelper();
        return args.length == 0 ? i18n.getText(key) : i18n.getText(key, args);
    }

    public static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '&': sb.append("&amp;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&#39;"); break;
                default: sb.append(c);
            }
        }
        return sb.toString();
    }

    public static boolean hasCookie(HttpServletRequest req, String name) {
        Cookie[] cs = req.getCookies();
        if (cs != null) {
            for (Cookie c : cs) {
                if (name.equals(c.getName())) {
                    return true;
                }
            }
        }
        return false;
    }

    public static String cookieValue(HttpServletRequest req, String name) {
        Cookie[] cs = req.getCookies();
        if (cs != null) {
            for (Cookie c : cs) {
                if (name.equals(c.getName()) && c.getValue() != null && !c.getValue().isEmpty()) {
                    return c.getValue();
                }
            }
        }
        return null;
    }

    public static void setCookie(HttpServletRequest req, HttpServletResponse resp, String name, int maxAge) {
        setCookie(req, resp, name, maxAge > 0 ? "1" : "", maxAge);
    }

    public static void setCookie(HttpServletRequest req, HttpServletResponse resp, String name, String value, int maxAge) {
        setCookie(req, resp, name, value, maxAge, "/");
    }

    /**
     * A cookie for {@code path} of this Jira. Written by hand: the servlet API of Jira 8 - 10 knows no SameSite. Lax is
     * enough, the way back from Keycloak is an ordinary GET navigation. Names and values are letters, digits, "-" and "_"
     * only: nothing else can get into the header.
     */
    static void setCookie(HttpServletRequest req, HttpServletResponse resp, String name, String value, int maxAge, String path) {
        if (!COOKIE_CHARS.matcher(name).matches() || !COOKIE_CHARS.matcher(value).matches()) {
            throw new IllegalArgumentException("unexpected character in a cookie");
        }
        String ctx = req.getContextPath() == null ? "" : req.getContextPath();
        boolean secure = req.isSecure() || Paths.baseUrl().startsWith("https:");
        resp.addHeader("Set-Cookie", name + "=" + (maxAge > 0 ? value : "")
                + "; Max-Age=" + Math.max(maxAge, 0)
                + (maxAge > 0 ? "" : "; Expires=Thu, 01 Jan 1970 00:00:10 GMT")
                + "; Path=" + ("/".equals(path) && !ctx.isEmpty() ? ctx : ctx + path)
                + (secure ? "; Secure" : "") + "; HttpOnly; SameSite=Lax");
    }

    /** Text from a request or a token, made safe for one log line: no line breaks or control characters, at most 300 chars. */
    public static String logSafe(Object o) {
        if (o == null) {
            return "null";
        }
        String v = o.toString();
        StringBuilder b = new StringBuilder(Math.min(v.length(), 300));
        for (int i = 0; i < v.length() && b.length() < 300; i++) {
            char c = v.charAt(i);
            b.append(c < 0x20 || c == 0x7f ? '?' : c);
        }
        return b.toString();
    }

    public static void noCache(HttpServletResponse resp) {
        resp.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
        resp.setHeader("Pragma", "no-cache");
        resp.setDateHeader("Expires", 0);
    }

    /** Writes an HTML page that Jira decorates (header, footer, styles). */
    public static void page(HttpServletResponse resp, String decorator, String title, String extraHead, String body)
            throws IOException {
        noCache(resp);
        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter w = resp.getWriter();
        w.write("<html><head><title>" + esc(title) + "</title>");
        w.write("<meta name=\"decorator\" content=\"" + esc(decorator) + "\"/>");
        if (extraHead != null) {
            w.write(extraHead);
        }
        w.write("</head><body>");
        w.write(body);
        w.write("</body></html>");
    }

    /** Error page for a failed sign-in: what happened, try again, or use the standard form. */
    public static void loginError(HttpServletRequest req, HttpServletResponse resp, String returnPath, String message,
                                  int status) throws IOException {
        // Show the standard form once after an error instead of looping back to Keycloak.
        setCookie(req, resp, COOKIE_SKIP, 300);
        String ctx = req.getContextPath();
        String retry = ctx + Paths.LOGIN + "?return=" + Oidc.enc(returnPath == null ? "/" : returnPath);
        String body = "<section class=\"aui-page-panel\" style=\"max-width:720px;margin:40px auto\"><div class=\"aui-page-panel-inner\"><section class=\"aui-page-panel-content\">"
                + "<h2>" + esc(t("kcsso.error.title")) + "</h2>"
                + "<div class=\"aui-message aui-message-error\"><p>" + esc(message) + "</p></div>"
                + "<p><a class=\"aui-button aui-button-primary\" href=\"" + esc(retry) + "\">" + esc(t("kcsso.error.retry")) + "</a> "
                + "<a class=\"aui-button aui-button-link\" href=\"" + esc(Paths.directLogin(ctx, returnPath)) + "\">" + esc(t("kcsso.error.form")) + "</a></p>"
                + "</section></div></section>";
        resp.setStatus(status);
        page(resp, "atl.general", t("kcsso.error.title"), null, body);
    }
}
