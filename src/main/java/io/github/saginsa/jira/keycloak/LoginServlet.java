package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;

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
@UnrestrictedAccess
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
        String rule = HeaderRules.match(s, req);
        if (rule != null) {
            log.debug("Not sent to Keycloak, rule \"{}\"", Web.logSafe(rule));
            resp.sendRedirect(Paths.formLogin(ctx, ret));
            return;
        }
        Oidc.Metadata md = null;
        if (Oidc.reachable(s.issuerNormalized())) {
            try {
                md = Oidc.metadata(s.issuerNormalized());
            } catch (IOException e) {
                log.warn("Keycloak is not reachable: {}", Web.logSafe(e));
            }
        }
        if (md == null) {
            // Keycloak is down: straight to the standard login form, no error page in between.
            Web.setCookie(req, resp, Web.COOKIE_SKIP, 300);
            resp.sendRedirect(Paths.formLogin(ctx, ret));
            return;
        }
        String state = State.create(ret, "1".equals(req.getParameter("retry")));
        String nonce = Oidc.random(24);
        String verifier = Oidc.random(48);
        Pending.put(req.getSession(true), state, new Pending(nonce, verifier, ret));
        resp.sendRedirect(Oidc.authorizationUrl(md, s, Paths.callbackUrl(), state, nonce, verifier));
    }
}
