package io.github.saginsa.jira.keycloak;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * /plugins/servlet/keycloak/login?return=/path  or  ?page=/login.jsp?os_destination=...
 * Works whenever the plugin is configured, even in mode OFF: admins can try it before switching it on.
 */
public class LoginServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(LoginServlet.class);

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Web.noCache(resp);
        String ctx = req.getContextPath();
        String ret = req.getParameter("return") != null
                ? Paths.safe(req.getParameter("return"))
                : Paths.returnFromPageString(req.getParameter("page"));
        Settings s = SettingsStore.load();
        if (SettingsStore.emergencyDisabled() || !s.isConfigured()) {
            resp.sendRedirect(Paths.directLogin(ctx, ret));
            return;
        }
        if (JiraLogin.isLoggedIn(req)) {
            resp.sendRedirect(ctx + ret);
            return;
        }
        Oidc.Metadata md;
        try {
            md = Oidc.metadata(s.issuerNormalized());
        } catch (IOException e) {
            log.warn("Keycloak is not reachable: {}", Web.logSafe(e));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.unreachable"), 503);
            return;
        }
        String state = Oidc.random(24);
        String nonce = Oidc.random(24);
        String verifier = Oidc.random(48);
        Pending.put(req.getSession(true), state, new Pending(nonce, verifier, ret));
        resp.sendRedirect(Oidc.authorizationUrl(md, s, Paths.callbackUrl(), state, nonce, verifier));
    }
}
