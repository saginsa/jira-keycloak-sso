package io.github.saginsa.jira.keycloak;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Minimal OpenID Connect client: discovery, authorization URL, code exchange, ID token validation. */
public final class Oidc {

    private static final int TIMEOUT_MS = 10000;
    private static final org.slf4j.Logger PROBE_LOG = org.slf4j.LoggerFactory.getLogger(Oidc.class);
    private static final long DISCOVERY_TTL_MS = 3600_000L;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Endpoints of one issuer. */
    public static final class Metadata {
        public final String issuer;
        public final String authorizationEndpoint;
        public final String tokenEndpoint;
        public final String endSessionEndpoint;
        public final String jwksUri;
        final long loadedAt = System.currentTimeMillis();
        final JWKSource<SecurityContext> keys;

        Metadata(Map<String, Object> m) throws IOException {
            issuer = req(m, "issuer");
            authorizationEndpoint = req(m, "authorization_endpoint");
            tokenEndpoint = req(m, "token_endpoint");
            jwksUri = req(m, "jwks_uri");
            Object es = m.get("end_session_endpoint");
            endSessionEndpoint = es == null ? null : es.toString();
            keys = JWKSourceBuilder
                    .create(new URL(jwksUri), new DefaultResourceRetriever(TIMEOUT_MS, TIMEOUT_MS, 1024 * 1024))
                    .retrying(true)
                    .build();
        }

        private static String req(Map<String, Object> m, String k) throws IOException {
            Object v = m.get(k);
            if (v == null || v.toString().isEmpty()) {
                throw new IOException("Discovery document has no " + k);
            }
            return v.toString();
        }
    }

    private static final Map<String, Metadata> CACHE = new ConcurrentHashMap<>();

    private Oidc() {
    }

    private static final int PROBE_TIMEOUT_MS = 3000;
    private static final long PROBE_TTL_MS = 30_000L;
    private static volatile String probeIssuer;
    private static volatile long probeAt;
    private static volatile boolean probeOk = true;

    /**
     * Does Keycloak answer right now? Checked with a short timeout before a user is sent there, the answer is kept
     * for 30 seconds. When Keycloak is down users get the standard login form instead of an error page of the proxy
     * in front of Keycloak.
     */
    public static boolean reachable(String issuer) {
        if (fresh(issuer)) {
            return probeOk;
        }
        synchronized (Oidc.class) {
            if (fresh(issuer)) {
                return probeOk;
            }
            boolean ok;
            String why = null;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(issuer + "/.well-known/openid-configuration").openConnection();
                c.setConnectTimeout(PROBE_TIMEOUT_MS);
                c.setReadTimeout(PROBE_TIMEOUT_MS);
                c.setRequestProperty("Accept", "application/json");
                int code = c.getResponseCode();
                ok = code == 200;
                if (!ok) {
                    why = "HTTP " + code;
                }
                try {
                    read(ok ? c.getInputStream() : c.getErrorStream());
                } catch (IOException | RuntimeException ignored) {
                    // the status is what counts
                }
            } catch (IOException e) {
                ok = false;
                why = e.toString();
            }
            boolean first = !issuer.equals(probeIssuer); // after a start or with a new address: nothing to compare with
            if (first ? !ok : ok != probeOk) {
                if (ok) {
                    PROBE_LOG.warn("Keycloak answers again, sign-in through Keycloak is back");
                } else {
                    PROBE_LOG.warn("Keycloak does not answer ({}), users get the standard login form", Web.logSafe(why));
                }
            }
            probeOk = ok;
            probeIssuer = issuer;
            probeAt = System.currentTimeMillis();
            return ok;
        }
    }

    private static boolean fresh(String issuer) {
        return issuer.equals(probeIssuer) && System.currentTimeMillis() - probeAt < PROBE_TTL_MS;
    }

    public static Metadata metadata(String issuer) throws IOException {
        Metadata md = CACHE.get(issuer);
        if (md != null && System.currentTimeMillis() - md.loadedAt < DISCOVERY_TTL_MS) {
            return md;
        }
        String json = get(issuer + "/.well-known/openid-configuration");
        Map<String, Object> m;
        try {
            m = JSONObjectUtils.parse(json);
        } catch (java.text.ParseException e) {
            throw new IOException("Discovery document is not JSON: " + e.getMessage());
        }
        md = new Metadata(m);
        if (!issuer.equals(md.issuer)) {
            throw new IOException("Issuer mismatch: configured " + issuer + ", discovery says " + md.issuer);
        }
        CACHE.put(issuer, md);
        return md;
    }

    public static void forget() {
        CACHE.clear();
    }

    public static String random(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static String pkceChallenge(String verifier) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String authorizationUrl(Metadata md, Settings s, String redirectUri, String state, String nonce,
                                          String verifier) {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("response_type", "code");
        p.put("client_id", s.clientId);
        p.put("redirect_uri", redirectUri);
        p.put("scope", s.scopes.trim().isEmpty() ? "openid" : s.scopes.trim());
        p.put("state", state);
        p.put("nonce", nonce);
        p.put("code_challenge", pkceChallenge(verifier));
        p.put("code_challenge_method", "S256");
        return md.authorizationEndpoint + (md.authorizationEndpoint.contains("?") ? "&" : "?") + form(p);
    }

    public static String endSessionUrl(Metadata md, Settings s, String idToken, String postLogoutRedirect) {
        if (md.endSessionEndpoint == null) {
            return null;
        }
        Map<String, String> p = new LinkedHashMap<>();
        if (idToken != null) {
            p.put("id_token_hint", idToken);
        }
        p.put("client_id", s.clientId);
        if (postLogoutRedirect != null) {
            p.put("post_logout_redirect_uri", postLogoutRedirect);
        }
        return md.endSessionEndpoint + (md.endSessionEndpoint.contains("?") ? "&" : "?") + form(p);
    }

    /** Exchanges the authorization code; returns the token endpoint response. */
    public static Map<String, Object> exchangeCode(Metadata md, Settings s, String code, String redirectUri,
                                                   String verifier) throws IOException {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("grant_type", "authorization_code");
        p.put("code", code);
        p.put("redirect_uri", redirectUri);
        p.put("code_verifier", verifier);
        p.put("client_id", s.clientId);
        HttpURLConnection c = (HttpURLConnection) new URL(md.tokenEndpoint).openConnection();
        c.setConnectTimeout(TIMEOUT_MS);
        c.setReadTimeout(TIMEOUT_MS);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        c.setRequestProperty("Accept", "application/json");
        if (!s.clientSecret.isEmpty()) {
            String basic = enc(s.clientId) + ":" + enc(s.clientSecret);
            c.setRequestProperty("Authorization",
                    "Basic " + Base64.getEncoder().encodeToString(basic.getBytes(StandardCharsets.UTF_8)));
        }
        try (OutputStream os = c.getOutputStream()) {
            os.write(form(p).getBytes(StandardCharsets.UTF_8));
        }
        int code2 = c.getResponseCode();
        String body = read(code2 >= 400 ? c.getErrorStream() : c.getInputStream());
        Map<String, Object> m;
        try {
            m = JSONObjectUtils.parse(body);
        } catch (java.text.ParseException e) {
            throw new IOException("Token endpoint answered HTTP " + code2 + " with non-JSON body");
        }
        if (code2 != 200 || m.get("id_token") == null) {
            Object err = m.get("error");
            Object desc = m.get("error_description");
            throw new IOException("Token endpoint answered HTTP " + code2 + ": " + err + (desc == null ? "" : " (" + desc + ")"));
        }
        return m;
    }

    /** Validates signature, issuer, audience, expiry and nonce of the ID token. */
    public static JWTClaimsSet validateIdToken(Metadata md, Settings s, String idToken, String nonce) throws Exception {
        DefaultJWTProcessor<SecurityContext> p = new DefaultJWTProcessor<>();
        p.setJWSKeySelector(new JWSVerificationKeySelector<>(new HashSet<>(Arrays.asList(
                JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
                JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
                JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512)), md.keys));
        p.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                s.clientId,
                new JWTClaimsSet.Builder().issuer(md.issuer).claim("nonce", nonce).build(),
                new HashSet<>(Arrays.asList("sub", "exp", "iat"))));
        return p.process(idToken, null);
    }

    static final String BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";

    /**
     * Validates a back-channel logout token: signature by the provider's keys, issuer, audience, iat, the logout
     * event, sid or sub, and no nonce (so an ID token cannot be replayed as a logout token).
     */
    public static JWTClaimsSet validateLogoutToken(Metadata md, Settings s, String token) throws Exception {
        DefaultJWTProcessor<SecurityContext> p = new DefaultJWTProcessor<>();
        p.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(
                JOSEObjectType.JWT, new JOSEObjectType("Logout"), new JOSEObjectType("logout+jwt"), null));
        p.setJWSKeySelector(new JWSVerificationKeySelector<>(new HashSet<>(Arrays.asList(
                JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
                JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
                JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512)), md.keys));
        p.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<SecurityContext>(
                new HashSet<>(Arrays.asList(s.clientId)),
                new JWTClaimsSet.Builder().issuer(md.issuer).build(),
                new HashSet<>(Arrays.asList("iat", "events")),
                new HashSet<>(Arrays.asList("nonce"))));
        JWTClaimsSet cs = p.process(token, null);
        Object events = cs.getClaim("events");
        if (!(events instanceof Map) || !((Map<?, ?>) events).containsKey(BACKCHANNEL_EVENT)) {
            throw new IllegalArgumentException("not a back-channel logout token");
        }
        if (cs.getClaim("sid") == null && cs.getSubject() == null) {
            throw new IllegalArgumentException("logout token without sid and sub");
        }
        return cs;
    }

    static String get(String url) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(TIMEOUT_MS);
        c.setReadTimeout(TIMEOUT_MS);
        c.setRequestProperty("Accept", "application/json");
        int code = c.getResponseCode();
        if (code != 200) {
            throw new IOException("GET " + url + " answered HTTP " + code);
        }
        return read(c.getInputStream());
    }

    private static String read(InputStream in) throws IOException {
        if (in == null) {
            return "";
        }
        try (InputStream is = in) {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) {
                bo.write(buf, 0, n);
                if (bo.size() > 1024 * 1024) {
                    throw new IOException("Response too large");
                }
            }
            return new String(bo.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    static String enc(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String form(Map<String, String> p) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : p.entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(enc(e.getKey())).append('=').append(enc(e.getValue()));
        }
        return sb.toString();
    }
}
