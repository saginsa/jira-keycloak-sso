package io.github.saginsa.jira.keycloak;

import com.atlassian.annotations.security.UnrestrictedAccess;
import com.atlassian.seraph.auth.DefaultAuthenticator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletOutputStream;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpServletResponseWrapper;
import javax.servlet.http.HttpSession;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

/**
 * After Jira has logged the user out, also end the Keycloak session (RP-initiated logout) and come back to where
 * Jira wanted to go. Jira's own logout runs untouched; its output is held back until we know the outcome.
 */
@UnrestrictedAccess
public class LogoutFilter implements Filter {

    private static final Logger log = LoggerFactory.getLogger(LogoutFilter.class);

    @Override
    public void init(FilterConfig filterConfig) {
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse resp = (HttpServletResponse) response;
        Settings s = SettingsStore.effective();
        HttpSession session = req.getSession(false);
        Object idToken = session == null ? null : session.getAttribute(CallbackServlet.ID_TOKEN_ATTR);
        boolean xhr = "XMLHttpRequest".equalsIgnoreCase(req.getHeader("X-Requested-With"));
        if (s.mode == Mode.OFF || !s.keycloakLogout || idToken == null) {
            chain.doFilter(request, response);
            return;
        }
        Holding w = new Holding(resp);
        chain.doFilter(request, w);
        HttpSession after = req.getSession(false);
        boolean loggedOut = after == null || after.getAttribute(DefaultAuthenticator.LOGGED_IN_KEY) == null;
        if (!loggedOut) {
            w.replay();
            return;
        }
        if (xhr) {
            // The JSM portal logs out in the background and then opens its login page: that page ends the Keycloak
            // session (LoginPageFilter). Without this the login page would sign the user straight back in.
            String key = LogoutHandoff.put(idToken.toString());
            if (key != null) {
                Web.setCookie(req, resp, Web.COOKIE_LOGOUT, key, LogoutHandoff.TTL_SECONDS);
            }
            w.replay();
            return;
        }
        String path = Paths.pathOf(req);
        boolean portal = path.startsWith(Paths.PORTAL_PREFIX);
        String back = w.location != null && !isLogoutAddress(w.location)
                ? absolute(req, w.location)
                : Paths.baseUrl() + Paths.LOGGED_OUT + (portal ? "?portal=1" : "");
        String url = null;
        try {
            url = Oidc.endSessionUrl(Oidc.metadata(s.issuerNormalized()), s, idToken.toString(), back);
        } catch (IOException e) {
            log.warn("Keycloak logout skipped: {}", Web.logSafe(e));
        }
        if (url == null) {
            w.replay();
            return;
        }
        resp.resetBuffer();
        resp.sendRedirect(url);
    }

    private static boolean isLogoutAddress(String loc) {
        return loc.contains("/logout") || loc.contains("/user/login");
    }

    private static String absolute(HttpServletRequest req, String loc) {
        if (loc.startsWith("http://") || loc.startsWith("https://")) {
            return loc;
        }
        String base = Paths.baseUrl();
        String ctx = req.getContextPath();
        if (loc.startsWith("/")) {
            String path = loc;
            if (ctx != null && !ctx.isEmpty() && path.startsWith(ctx)) {
                path = path.substring(ctx.length());
            }
            return base + path;
        }
        return base + "/" + loc;
    }

    @Override
    public void destroy() {
    }

    /** Keeps redirects and body in memory; headers (e.g. cookies cleared by logout) go through. */
    static final class Holding extends HttpServletResponseWrapper {
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        String location;
        Integer status;
        PrintWriter writer;
        ServletOutputStream stream;

        Holding(HttpServletResponse r) {
            super(r);
        }

        @Override
        public void sendRedirect(String loc) {
            location = loc;
        }

        @Override
        public void setStatus(int sc) {
            status = sc;
        }

        @Override
        public void setContentLength(int len) {
        }

        @Override
        public void setContentLengthLong(long len) {
        }

        @Override
        public void setHeader(String name, String value) {
            if (!"Content-Length".equalsIgnoreCase(name)) {
                super.setHeader(name, value);
            }
        }

        @Override
        public void flushBuffer() {
        }

        @Override
        public boolean isCommitted() {
            return false;
        }

        @Override
        public ServletOutputStream getOutputStream() {
            if (stream == null) {
                stream = new ServletOutputStream() {
                    @Override
                    public boolean isReady() {
                        return true;
                    }

                    @Override
                    public void setWriteListener(WriteListener writeListener) {
                    }

                    @Override
                    public void write(int b) {
                        body.write(b);
                    }

                    @Override
                    public void write(byte[] b, int off, int len) {
                        body.write(b, off, len);
                    }
                };
            }
            return stream;
        }

        @Override
        public PrintWriter getWriter() {
            if (writer == null) {
                String enc = getCharacterEncoding();
                writer = new PrintWriter(new OutputStreamWriter(body,
                        enc == null ? StandardCharsets.ISO_8859_1 : java.nio.charset.Charset.forName(enc)));
            }
            return writer;
        }

        void replay() throws IOException {
            HttpServletResponse r = (HttpServletResponse) getResponse();
            if (writer != null) {
                writer.flush();
            }
            if (location != null) {
                r.sendRedirect(location);
                return;
            }
            if (status != null) {
                r.setStatus(status);
            }
            if (body.size() > 0) {
                r.getOutputStream().write(body.toByteArray());
            }
        }
    }
}
