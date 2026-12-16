package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.SystemAdminOnly;
import com.atlassian.annotations.security.UnrestrictedAccess;
import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.security.xsrf.XsrfTokenGenerator;
import com.atlassian.sal.api.user.UserKey;
import com.atlassian.sal.api.user.UserManager;
import com.atlassian.sal.api.websudo.WebSudoManager;
import com.atlassian.sal.api.websudo.WebSudoSessionException;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/** /plugins/servlet/keycloak/admin — settings page, system administrators only (with WebSudo). */
@UnrestrictedAccess // opening the page: allowed() sends visitors to the login form and lets in system administrators only
public class AdminServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!allowed(req, resp)) {
            return;
        }
        render(req, resp, SettingsStore.load(), null, null);
    }

    @Override
    @SystemAdminOnly // Jira 10 checks it itself, before and besides allowed()
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!allowed(req, resp)) {
            return;
        }
        XsrfTokenGenerator xsrf = ComponentAccessor.getComponent(XsrfTokenGenerator.class);
        if (!xsrf.validateToken(req, req.getParameter("atl_token"))) {
            resp.sendError(HttpServletResponse.SC_FORBIDDEN, "XSRF check failed");
            return;
        }
        Settings old = SettingsStore.load();
        Settings s = new Settings();
        s.mode = Mode.parse(req.getParameter("mode"));
        s.issuer = trim(req.getParameter("issuer"));
        s.clientId = trim(req.getParameter("clientId"));
        String secret = req.getParameter("clientSecret");
        boolean secretTyped = secret != null && !secret.trim().isEmpty();
        boolean secretCleared = "1".equals(req.getParameter("clearSecret"));
        s.secretFile = old.secretFile;
        if (s.secretFile != null) {
            s.clientSecret = old.clientSecret; // the file decides, the form has no field for it
        } else if (secretCleared) {
            s.clientSecret = "";
        } else {
            s.clientSecret = secretTyped ? secret.trim() : old.clientSecret;
        }
        s.scopes = trim(req.getParameter("scopes"));
        s.usernameClaim = trim(req.getParameter("usernameClaim"));
        if (s.usernameClaim.isEmpty()) {
            s.usernameClaim = "preferred_username";
        }
        s.buttonText = trim(req.getParameter("buttonText"));
        s.portal = "1".equals(req.getParameter("portal"));
        s.autoOnDashboard = "1".equals(req.getParameter("autoOnDashboard"));
        s.autoOnSearch = "1".equals(req.getParameter("autoOnSearch"));
        s.keycloakLogout = "1".equals(req.getParameter("keycloakLogout"));
        s.rememberMe = "1".equals(req.getParameter("rememberMe"));
        s.allowRules = req.getParameter("allowRules") == null ? "" : req.getParameter("allowRules").trim();
        s.denyRules = req.getParameter("denyRules") == null ? "" : req.getParameter("denyRules").trim();
        s.noRedirectRules = req.getParameter("noRedirectRules") == null ? "" : req.getParameter("noRedirectRules").trim();

        String error = null;
        // Only for a new address: with the old one everything else, switching off first of all, must still save.
        if (!s.issuer.isEmpty() && !s.issuerNormalized().equals(old.issuerNormalized())) {
            String problem = Settings.addressProblem(s.issuer, SettingsStore.httpAllowed());
            if (problem != null) {
                error = Web.t(problem);
            } else if (old.hasSavedSecret() && !secretTyped && !secretCleared) {
                error = Web.t("kcsso.admin.secret.again"); // the saved secret is not sent to another server unasked
            }
            if (error != null) {
                render(req, resp, s, null, error);
                return;
            }
        }
        try {
            new ClaimRules(s.allowRules);
            new ClaimRules(s.denyRules);
        } catch (IllegalArgumentException e) {
            error = Web.t("kcsso.admin.badrule", e.getMessage());
        }
        if (error == null) {
            try {
                String browser = new HeaderRules(s.noRedirectRules).matchesBrowser();
                if (browser != null) {
                    error = Web.t("kcsso.admin.noredirect.browser", browser);
                }
            } catch (IllegalArgumentException e) {
                error = Web.t("kcsso.admin.noredirect.bad", e.getMessage());
            }
        }
        if (error == null && s.mode != Mode.OFF && !s.isConfigured()) {
            error = Web.t("kcsso.admin.needissuer");
        }
        String check = null;
        if (error == null && s.isConfigured()) {
            Oidc.forget();
            try {
                Oidc.Metadata md = Oidc.metadata(s.issuerNormalized());
                check = Web.t("kcsso.admin.discovery.ok", md.issuer);
            } catch (IOException e) {
                if (s.mode != Mode.OFF) {
                    error = Web.t("kcsso.admin.discovery.fail", e.getMessage());
                } else {
                    check = Web.t("kcsso.admin.discovery.fail", e.getMessage());
                }
            }
        }
        if (error != null) {
            render(req, resp, s, null, error);
            return;
        }
        SettingsStore.save(s);
        AuditLog.settingsChanged(ComponentAccessor.getJiraAuthenticationContext().getLoggedInUser().getUsername(),
                Settings.changes(old, s));
        render(req, resp, s, Web.t("kcsso.admin.saved") + (check == null ? "" : " " + check), null);
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }

    private boolean allowed(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        UserManager um = ComponentAccessor.getOSGiComponentInstanceOfType(UserManager.class);
        UserKey key = um.getRemoteUserKey(req);
        if (key == null) {
            resp.sendRedirect(req.getContextPath() + "/login.jsp?direct=1&os_destination=" + Oidc.enc(Paths.ADMIN));
            return false;
        }
        if (!um.isSystemAdmin(key)) {
            resp.sendError(HttpServletResponse.SC_FORBIDDEN);
            return false;
        }
        WebSudoManager ws = ComponentAccessor.getOSGiComponentInstanceOfType(WebSudoManager.class);
        try {
            ws.willExecuteWebSudoRequest(req);
        } catch (WebSudoSessionException e) {
            ws.enforceWebSudoProtection(req, resp);
            return false;
        }
        return true;
    }

    private void render(HttpServletRequest req, HttpServletResponse resp, Settings s, String ok, String error)
            throws IOException {
        String ctx = req.getContextPath();
        String base = Paths.baseUrl();
        XsrfTokenGenerator xsrf = ComponentAccessor.getComponent(XsrfTokenGenerator.class);
        StringBuilder b = new StringBuilder();
        b.append("<header class=\"aui-page-header\"><div class=\"aui-page-header-inner\"><div class=\"aui-page-header-main\"><h2>")
                .append(Web.esc(Web.t("kcsso.admin.title"))).append("</h2></div></div></header>");
        if (SettingsStore.emergencyDisabled()) {
            b.append(msg("warning", Web.t("kcsso.admin.emergency", SettingsStore.DISABLE_PROPERTY, SettingsStore.DISABLE_FILE)));
        }
        if (ok != null) {
            b.append(msg("success", ok));
        }
        if (error != null) {
            b.append(msg("error", error));
        }
        b.append("<form class=\"aui\" method=\"post\" action=\"").append(Web.esc(ctx + Paths.ADMIN)).append("\" autocomplete=\"off\">");
        b.append("<input type=\"hidden\" name=\"atl_token\" value=\"").append(Web.esc(xsrf.generateToken(req))).append("\"/>");

        b.append("<fieldset class=\"group\"><legend><span>").append(Web.esc(Web.t("kcsso.admin.mode"))).append("</span></legend>");
        for (Mode m : Mode.values()) {
            b.append("<div class=\"radio\"><input class=\"radio\" type=\"radio\" name=\"mode\" id=\"mode-").append(m.name())
                    .append("\" value=\"").append(m.name()).append("\"").append(s.mode == m ? " checked" : "").append("/>")
                    .append("<label for=\"mode-").append(m.name()).append("\">").append(Web.esc(Web.t("kcsso.mode." + m.name()))).append("</label>")
                    .append("<div class=\"description\">").append(Web.esc(Web.t("kcsso.mode." + m.name() + ".desc"))).append("</div></div>");
        }
        b.append("</fieldset>");

        text(b, "issuer", Web.t("kcsso.admin.issuer"), s.issuer, "https://sso.example.com/realms/example", Web.t("kcsso.admin.issuer.desc"));
        text(b, "clientId", Web.t("kcsso.admin.clientId"), s.clientId, "jira", null);
        secret(b, s);
        text(b, "scopes", Web.t("kcsso.admin.scopes"), s.scopes, "openid profile email", null);
        text(b, "usernameClaim", Web.t("kcsso.admin.usernameClaim"), s.usernameClaim, "preferred_username", Web.t("kcsso.admin.usernameClaim.desc"));
        text(b, "buttonText", Web.t("kcsso.admin.buttonText"), s.buttonText, Web.t("kcsso.button.default"), null);

        b.append("<fieldset class=\"group\"><legend><span>").append(Web.esc(Web.t("kcsso.admin.options"))).append("</span></legend>");
        check(b, "portal", s.portal, Web.t("kcsso.admin.portal"));
        check(b, "autoOnDashboard", s.autoOnDashboard, Web.t("kcsso.admin.autoOnDashboard"));
        check(b, "autoOnSearch", s.autoOnSearch, Web.t("kcsso.admin.autoOnSearch"));
        check(b, "keycloakLogout", s.keycloakLogout, Web.t("kcsso.admin.keycloakLogout"));
        check(b, "rememberMe", s.rememberMe, Web.t("kcsso.admin.rememberMe"));
        b.append("</fieldset>");

        area(b, "allowRules", Web.t("kcsso.admin.allow"), s.allowRules, Web.t("kcsso.admin.rules.desc"));
        area(b, "denyRules", Web.t("kcsso.admin.deny"), s.denyRules, null);
        area(b, "noRedirectRules", Web.t("kcsso.admin.noredirect"), s.noRedirectRules, Web.t("kcsso.admin.noredirect.desc"));

        b.append("<div class=\"buttons-container\"><div class=\"buttons\"><input class=\"aui-button aui-button-primary\" type=\"submit\" value=\"")
                .append(Web.esc(Web.t("kcsso.admin.save"))).append("\"/></div></div></form>");

        b.append("<h3>").append(Web.esc(Web.t("kcsso.admin.info"))).append("</h3><table class=\"aui\"><tbody>");
        row(b, Web.t("kcsso.admin.info.redirect"), base + "/*");
        row(b, Web.t("kcsso.admin.info.callback"), base + Paths.CALLBACK);
        row(b, Web.t("kcsso.admin.info.backchannel"), base + Paths.BACKCHANNEL_LOGOUT);
        row(b, Web.t("kcsso.admin.info.direct"), base + "/login.jsp?direct=1");
        row(b, Web.t("kcsso.admin.info.directPortal"), base + "/servicedesk/customer/user/login?direct=1");
        row(b, Web.t("kcsso.admin.info.test"), base + Paths.LOGIN);
        row(b, Web.t("kcsso.admin.info.emergency"), "-D" + SettingsStore.DISABLE_PROPERTY + "=true  /  <jira-home>/" + SettingsStore.DISABLE_FILE);
        b.append("</tbody></table>");

        String head = "<meta name=\"admin.active.section\" content=\"admin_system_menu/top_system_section/security_section\"/>"
                + "<meta name=\"admin.active.tab\" content=\"keycloak-sso-admin\"/>";
        Web.page(resp, "atl.admin", Web.t("kcsso.admin.title"), head, b.toString());
    }

    private static String msg(String type, String text) {
        return "<div class=\"aui-message aui-message-" + type + "\"><p>" + Web.esc(text) + "</p></div>";
    }

    private static void secret(StringBuilder b, Settings s) {
        b.append("<div class=\"field-group\"><label for=\"clientSecret\">").append(Web.esc(Web.t("kcsso.admin.clientSecret"))).append("</label>");
        if (s.secretFile != null) {
            b.append("<span class=\"field-value\" id=\"clientSecret\"><code>").append(Web.esc(s.secretFile)).append("</code></span>")
                    .append("<div class=\"description\">").append(Web.esc(Web.t("kcsso.admin.secret.file"))).append("</div>");
            if (s.clientSecret.isEmpty()) {
                b.append("<div class=\"error\">").append(Web.esc(Web.t("kcsso.admin.secret.file.bad"))).append("</div>");
            }
            b.append("</div>");
            return;
        }
        b.append("<input class=\"text long-field\" type=\"password\" id=\"clientSecret\" name=\"clientSecret\" autocomplete=\"new-password\" placeholder=\"")
                .append(Web.esc(s.clientSecret.isEmpty() ? "" : Web.t("kcsso.admin.secret.set"))).append("\"/>")
                .append("<div class=\"description\">").append(Web.esc(Web.t("kcsso.admin.secret.desc"))).append("</div>");
        if (!s.clientSecret.isEmpty()) {
            b.append("<div class=\"checkbox\"><input class=\"checkbox\" type=\"checkbox\" name=\"clearSecret\" id=\"clearSecret\" value=\"1\"/><label for=\"clearSecret\">")
                    .append(Web.esc(Web.t("kcsso.admin.secret.clear"))).append("</label></div>");
        }
        b.append("</div>");
    }

    private static void text(StringBuilder b, String name, String label, String value, String placeholder, String desc) {
        b.append("<div class=\"field-group\"><label for=\"").append(name).append("\">").append(Web.esc(label)).append("</label>")
                .append("<input class=\"text long-field\" type=\"text\" id=\"").append(name).append("\" name=\"").append(name)
                .append("\" value=\"").append(Web.esc(value)).append("\" placeholder=\"").append(Web.esc(placeholder)).append("\"/>");
        if (desc != null) {
            b.append("<div class=\"description\">").append(Web.esc(desc)).append("</div>");
        }
        b.append("</div>");
    }

    private static void area(StringBuilder b, String name, String label, String value, String desc) {
        b.append("<div class=\"field-group\"><label for=\"").append(name).append("\">").append(Web.esc(label)).append("</label>")
                .append("<textarea class=\"textarea long-field\" rows=\"4\" id=\"").append(name).append("\" name=\"").append(name).append("\">")
                .append(Web.esc(value)).append("</textarea>");
        if (desc != null) {
            b.append("<div class=\"description\">").append(Web.esc(desc)).append("</div>");
        }
        b.append("</div>");
    }

    private static void check(StringBuilder b, String name, boolean value, String label) {
        b.append("<div class=\"checkbox\"><input class=\"checkbox\" type=\"checkbox\" name=\"").append(name).append("\" id=\"").append(name)
                .append("\" value=\"1\"").append(value ? " checked" : "").append("/><label for=\"").append(name).append("\">")
                .append(Web.esc(label)).append("</label></div>");
    }

    private static void row(StringBuilder b, String k, String v) {
        b.append("<tr><th>").append(Web.esc(k)).append("</th><td><code>").append(Web.esc(v)).append("</code></td></tr>");
    }
}
