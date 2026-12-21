package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;
import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.user.ApplicationUser;
import com.nimbusds.jwt.JWTClaimsSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.util.Map;

/** /plugins/servlet/keycloak/callback — Keycloak sends the user back here with ?code=…&state=… */
@UnrestrictedAccess
public class CallbackServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(CallbackServlet.class);
    public static final String ID_TOKEN_ATTR = "io.github.saginsa.kcsso.idToken";

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Web.noCache(resp);
        String ctx = req.getContextPath();
        Settings s = SettingsStore.load();
        String state = req.getParameter("state");
        Pending p = Pending.take(req, resp, state);
        String ret = Pending.returnPath(req, state);
        if (SettingsStore.emergencyDisabled() || !s.isConfigured()) {
            resp.sendRedirect(Paths.directLogin(ctx, ret));
            return;
        }
        if (p == null) {
            // The sign-in was started in another browser (an Office application that followed the redirects itself),
            // this answer was already used, or the sign-in simply expired.
            if (JiraLogin.isLoggedIn(req)) {
                resp.sendRedirect(Paths.location(ctx, ret));
                return;
            }
            if (restart(req, resp, state, ret)) {
                return;
            }
            Web.loginError(req, resp, ret, Web.t("kcsso.error.state"), 400);
            return;
        }
        String error = req.getParameter("error");
        if (error != null) {
            String desc = req.getParameter("error_description");
            log.info("Keycloak returned error {} ({})", Web.logSafe(error), Web.logSafe(desc));
            if (JiraLogin.isLoggedIn(req)) {
                resp.sendRedirect(Paths.location(ctx, ret));
                return;
            }
            // "authentication_expired": the Keycloak login page stayed open too long, or the user signed in in another tab.
            if ("temporarily_unavailable".equals(error) && restart(req, resp, state, ret)) {
                return;
            }
            Web.loginError(req, resp, ret, Web.t("kcsso.error.keycloak", error + (desc == null ? "" : ": " + desc)), 400);
            return;
        }
        String code = req.getParameter("code");
        if (code == null || code.isEmpty()) {
            Web.loginError(req, resp, ret, Web.t("kcsso.error.state"), 400);
            return;
        }

        String idToken;
        Map<String, Object> claims;
        try {
            Oidc.Metadata md = Oidc.metadata(s.issuerNormalized());
            Map<String, Object> tokens = Oidc.exchangeCode(md, s, code, Paths.callbackUrl(), p.verifier);
            idToken = tokens.get("id_token").toString();
            JWTClaimsSet cs = Oidc.validateIdToken(md, s, idToken, p.nonce);
            claims = cs.getClaims();
        } catch (Exception e) {
            log.warn("Keycloak sign-in failed: {}", Web.logSafe(e));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.token", e.getMessage()), 502);
            return;
        }

        Object u = claims.get(s.usernameClaim);
        String username = u == null ? "" : u.toString().trim();
        if (username.isEmpty()) {
            Web.loginError(req, resp, ret, Web.t("kcsso.error.noclaim", s.usernameClaim), 403);
            return;
        }
        String denied;
        try {
            denied = ClaimRules.check(s, claims);
        } catch (IllegalArgumentException e) {
            log.error("Broken sign-in rule: {}", Web.logSafe(e.getMessage()));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.rules"), 500);
            return;
        }
        if (denied != null) {
            log.info("Keycloak sign-in of {} refused: {}", Web.logSafe(username), Web.logSafe(denied));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.denied", username), 403);
            return;
        }
        ApplicationUser user = ComponentAccessor.getUserManager().getUserByName(username);
        if (user == null) {
            log.info("Keycloak sign-in: no Jira user {}", Web.logSafe(username));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.nouser", username), 403);
            return;
        }
        if (!user.isActive()) {
            Web.loginError(req, resp, ret, Web.t("kcsso.error.inactive", username), 403);
            return;
        }
        boolean ok;
        try {
            // Another tab may have signed the same user in meanwhile: a second sign-in would end the session its page uses.
            ok = JiraLogin.isLoggedInAs(user) || JiraLogin.establish(req, resp, user, s.rememberMe);
        } catch (Exception e) {
            log.error("Could not establish a Jira session for " + Web.logSafe(username), e);
            Web.loginError(req, resp, ret, Web.t("kcsso.error.session"), 500);
            return;
        }
        if (!ok) {
            log.info("Keycloak sign-in: Jira does not allow {} to log in", Web.logSafe(username));
            Web.loginError(req, resp, ret, Web.t("kcsso.error.notallowed", username), 403);
            return;
        }
        HttpSession session = req.getSession(true);
        session.setAttribute(ID_TOKEN_ATTR, idToken);
        Sessions.register(str(claims.get("sid")), str(claims.get("sub")), session);
        Web.setCookie(req, resp, Web.COOKIE_SKIP, 0);
        Web.setCookie(req, resp, Web.COOKIE_DIRECT, 0);
        log.info("Keycloak sign-in: {}", user.getName());
        resp.sendRedirect(Paths.location(ctx, ret));
    }

    /** Start the sign-in once more, unless this one was already a retry. Keycloak usually signs the user in silently. */
    private static boolean restart(HttpServletRequest req, HttpServletResponse resp, String state, String ret) throws IOException {
        if (State.isRetry(state)) {
            return false;
        }
        resp.sendRedirect(req.getContextPath() + Paths.LOGIN + "?retry=1&return=" + Oidc.enc(ret));
        return true;
    }

    private static String str(Object o) {
        return o == null ? null : o.toString();
    }
}
