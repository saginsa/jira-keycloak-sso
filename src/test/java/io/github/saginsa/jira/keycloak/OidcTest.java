package io.github.saginsa.jira.keycloak;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** ID tokens and logout tokens: only a token signed by this provider for this client, in time, is accepted. */
public class OidcTest {

    private static HttpServer server;
    private static String issuer;
    private static RSAKey key;
    private static RSAKey foreignKey;
    private static Oidc.Metadata md;
    private static Settings settings;

    interface Validation {
        void run(String token) throws Exception;
    }

    private static final Validation ID_TOKEN = t -> Oidc.validateIdToken(md, settings, t, "nonce-1");
    private static final Validation LOGOUT_TOKEN = t -> Oidc.validateLogoutToken(md, settings, t);

    @BeforeClass
    public static void provider() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("k1").generate();
        foreignKey = new RSAKeyGenerator(2048).keyID("k1").generate();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/realms/test";
        answer("/realms/test/.well-known/openid-configuration", discovery(issuer));
        answer("/realms/other/.well-known/openid-configuration", discovery(issuer));
        answer("/realms/broken/.well-known/openid-configuration", "<html>");
        answer("/keys", new JWKSet(key.toPublicJWK()).toString());
        server.start();
        settings = new Settings();
        settings.issuer = issuer;
        settings.clientId = "jira";
        md = Oidc.metadata(issuer);
    }

    @AfterClass
    public static void stop() {
        server.stop(0);
        Oidc.forget();
    }

    private static void answer(String path, String body) {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        server.createContext(path, x -> {
            x.sendResponseHeaders(200, b.length);
            x.getResponseBody().write(b);
            x.close();
        });
    }

    private static String discovery(String iss) {
        String host = iss.substring(0, iss.indexOf("/realms"));
        return "{\"issuer\":\"" + iss + "\",\"authorization_endpoint\":\"" + iss + "/auth\",\"token_endpoint\":\"" + iss
                + "/token\",\"end_session_endpoint\":\"" + iss + "/logout\",\"jwks_uri\":\"" + host + "/keys\"}";
    }

    private static Date in(int seconds) {
        return new Date(System.currentTimeMillis() + seconds * 1000L);
    }

    private static JWTClaimsSet.Builder idToken() {
        return new JWTClaimsSet.Builder().issuer(issuer).audience("jira").subject("anna").issueTime(in(0))
                .expirationTime(in(60)).claim("nonce", "nonce-1");
    }

    private static JWTClaimsSet.Builder logoutToken() {
        Map<String, Object> events = new HashMap<>();
        events.put(Oidc.BACKCHANNEL_EVENT, Collections.emptyMap());
        return new JWTClaimsSet.Builder().issuer(issuer).audience("jira").issueTime(in(0)).claim("sid", "s1")
                .claim("events", events);
    }

    private static String sign(RSAKey k, String typ, JWTClaimsSet.Builder claims) throws Exception {
        SignedJWT j = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1")
                .type(typ == null ? null : new JOSEObjectType(typ)).build(), claims.build());
        j.sign(new RSASSASigner(k));
        return j.serialize();
    }

    private static void refused(String why, Validation v, String token) {
        try {
            v.run(token);
        } catch (Exception e) {
            return;
        }
        fail("accepted: " + why);
    }

    @Test
    public void goodIdToken() throws Exception {
        assertEquals("anna", Oidc.validateIdToken(md, settings, sign(key, "JWT", idToken()), "nonce-1").getSubject());
    }

    @Test
    public void badIdTokens() throws Exception {
        refused("foreign key", ID_TOKEN, sign(foreignKey, "JWT", idToken()));
        refused("no signature", ID_TOKEN, new PlainJWT(idToken().build()).serialize());
        SignedJWT hs = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("k1").build(), idToken().build());
        hs.sign(new MACSigner(key.toRSAPublicKey().getEncoded()));
        refused("HS256 with the public key as the secret", ID_TOKEN, hs.serialize());
        String good = sign(key, "JWT", idToken());
        String[] parts = good.split("\\.");
        refused("changed claims", ID_TOKEN, parts[0] + "." + new PlainJWT(idToken().subject("admin").build())
                .serialize().split("\\.")[1] + "." + parts[2]);
        refused("expired", ID_TOKEN, sign(key, "JWT", idToken().expirationTime(in(-600))));
        refused("without exp", ID_TOKEN, sign(key, "JWT", idToken().expirationTime(null)));
        refused("without sub", ID_TOKEN, sign(key, "JWT", idToken().subject(null)));
        refused("other client", ID_TOKEN, sign(key, "JWT", idToken().audience("wiki")));
        refused("other issuer", ID_TOKEN, sign(key, "JWT", idToken().issuer("https://evil.example.com")));
        refused("other nonce", ID_TOKEN, sign(key, "JWT", idToken().claim("nonce", "nonce-2")));
        refused("without nonce", ID_TOKEN, sign(key, "JWT", idToken().claim("nonce", null)));
        refused("logout token", ID_TOKEN, sign(key, "logout+jwt", logoutToken()));
        refused("garbage", ID_TOKEN, "a.b.c");
    }

    @Test
    public void goodLogoutTokens() throws Exception {
        for (String typ : new String[] {null, "JWT", "logout+jwt"}) {
            assertEquals("s1", Oidc.validateLogoutToken(md, settings, sign(key, typ, logoutToken())).getStringClaim("sid"));
        }
        assertEquals("anna", Oidc.validateLogoutToken(md, settings,
                sign(key, "logout+jwt", logoutToken().claim("sid", null).subject("anna"))).getSubject());
    }

    @Test
    public void badLogoutTokens() throws Exception {
        refused("foreign key", LOGOUT_TOKEN, sign(foreignKey, "logout+jwt", logoutToken()));
        refused("no signature", LOGOUT_TOKEN, new PlainJWT(logoutToken().build()).serialize());
        refused("an ID token", LOGOUT_TOKEN, sign(key, "JWT", idToken()));
        refused("with nonce", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().claim("nonce", "n")));
        refused("other event", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().claim("events", Collections.singletonMap("x", "y"))));
        refused("events is text", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().claim("events", Oidc.BACKCHANNEL_EVENT)));
        refused("without sid and sub", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().claim("sid", null)));
        refused("other client", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().audience("wiki")));
        refused("other issuer", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().issuer("https://evil.example.com")));
        refused("expired", LOGOUT_TOKEN, sign(key, "logout+jwt", logoutToken().expirationTime(in(-600))));
        refused("unknown type", LOGOUT_TOKEN, sign(key, "at+jwt", logoutToken()));
    }

    @Test
    public void discoveryOfAnotherIssuerIsRefused() {
        for (String realm : new String[] {"/realms/other", "/realms/broken", "/realms/missing"}) {
            try {
                Oidc.metadata(issuer.replace("/realms/test", realm));
                fail(realm);
            } catch (java.io.IOException expected) {
                assertTrue(expected.getMessage().length() > 0);
            }
        }
    }

    /** Example of RFC 7636, appendix B. */
    @Test
    public void pkce() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                Oidc.pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    @Test
    public void addressesSentToKeycloak() {
        String url = Oidc.authorizationUrl(md, settings, "https://jira.example.com/cb", "st", "no", "ver");
        Map<String, String> q = Paths.parseQuery(url.substring(url.indexOf('?') + 1));
        assertTrue(url.startsWith(issuer + "/auth?"));
        assertEquals("code", q.get("response_type"));
        assertEquals("jira", q.get("client_id"));
        assertEquals("https://jira.example.com/cb", q.get("redirect_uri"));
        assertEquals("S256", q.get("code_challenge_method"));
        assertNull("the verifier itself is never sent in the address", q.get("code_verifier"));
        assertEquals(issuer + "/logout?id_token_hint=tok&client_id=jira", Oidc.endSessionUrl(md, settings, "tok", null));
    }
}
