package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.bc.security.login.LoginService;
import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.user.ApplicationUser;
import com.atlassian.seraph.auth.Authenticator;
import com.atlassian.seraph.auth.DefaultAuthenticator;
import com.atlassian.seraph.auth.LoginReason;
import com.atlassian.seraph.config.SecurityConfigFactory;
import com.atlassian.seraph.service.rememberme.RememberMeService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.Principal;

/**
 * Logs a user into Jira exactly the way the login form does after the password check: Seraph's
 * {@code authoriseUserAndEstablishSession} (role check, new session id, principal in session). No seraph-config.xml edits.
 */
public final class JiraLogin {

    private static final Logger log = LoggerFactory.getLogger(JiraLogin.class);

    private JiraLogin() {
    }

    public static boolean isLoggedIn(HttpServletRequest req) {
        if (ComponentAccessor.getJiraAuthenticationContext().getLoggedInUser() != null) {
            return true;
        }
        HttpSession s = req.getSession(false);
        try {
            return s != null && s.getAttribute(DefaultAuthenticator.LOGGED_IN_KEY) != null;
        } catch (IllegalStateException ended) {
            return false; // by a sign-in in another tab, right now
        }
    }

    /** Is this very user signed in already, in this session? */
    public static boolean isLoggedInAs(ApplicationUser user) {
        return user.equals(ComponentAccessor.getJiraAuthenticationContext().getLoggedInUser());
    }

    /** @return true when the user is now logged in */
    public static boolean establish(HttpServletRequest req, HttpServletResponse resp, ApplicationUser user,
                                    boolean rememberMe) throws Exception {
        Authenticator a = SecurityConfigFactory.getInstance().getAuthenticator();
        Method m = find(a.getClass(), "authoriseUserAndEstablishSession",
                HttpServletRequest.class, HttpServletResponse.class, Principal.class);
        m.setAccessible(true);
        boolean ok;
        try {
            ok = (Boolean) m.invoke(a, req, resp, user);
        } catch (InvocationTargetException e) {
            if (!(e.getCause() instanceof IllegalStateException)) {
                throw e;
            }
            // Another tab signed in with the same old session and ended it halfway through; now there is a new one.
            ok = (Boolean) m.invoke(a, req, resp, user);
        }
        if (!ok) {
            LoginReason.AUTHORISATION_FAILED.stampRequestResponse(req, resp);
            return false;
        }
        LoginReason.OK.stampRequestResponse(req, resp);
        if (rememberMe) {
            try {
                Method rm = find(a.getClass(), "getRememberMeService");
                rm.setAccessible(true);
                RememberMeService svc = (RememberMeService) rm.invoke(a);
                svc.addRememberMeCookie(req, resp, user.getName());
            } catch (Exception e) {
                log.warn("Could not set the remember-me cookie: {}", e.toString());
            }
        }
        try {
            ComponentAccessor.getJiraAuthenticationContext().setLoggedInUser(user);
            LoginService ls = ComponentAccessor.getComponent(LoginService.class);
            if (ls != null) {
                ls.updateLastLoginTime(user);
            }
        } catch (RuntimeException e) {
            log.debug("Last login time not updated", e);
        }
        return true;
    }

    private static Method find(Class<?> c, String name, Class<?>... args) throws NoSuchMethodException {
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            try {
                return k.getDeclaredMethod(name, args);
            } catch (NoSuchMethodException e) {
                // look in the superclass
            }
        }
        throw new NoSuchMethodException(c.getName() + "." + name);
    }
}
