package com.example.uberprojectauthservice;

import com.example.contracts.App;
import com.example.contracts.Flag;
import com.example.websupport.Flags;
import com.example.websupport.ResourceServerAutoConfiguration;
import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestDatabase.class)
class AuthApiTest {

    private static final AtomicInteger NUMBER = new AtomicInteger(10_000_000);
    private static final String PASSWORD = "long-enough-1";

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry registry) throws Exception {
        String key = Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate().getEncoded());
        registry.add("JWT_PRIVATE_KEY", () -> key);
    }

    @Autowired
    private MockMvcTester mvc;
    @Autowired
    private JdbcClient db;
    @Autowired
    private JwtDecoder decoder;
    @Autowired
    private SigningKeys keys;
    @Autowired
    private OneTimeTokens tokens;
    @Autowired
    private Totp totp;
    @MockitoBean
    private JavaMailSender mail;
    @MockitoSpyBean
    private Flags flags;

    private MvcTestResult send(HttpMethod method, String path, App app, String body, String token, Cookie... cookies) {
        var request = mvc.method(method).uri(path.startsWith("/internal") ? path : "/api/v1/auth/" + path).contentType(MediaType.APPLICATION_JSON);
        if (app != null) {
            request.header(App.HEADER, app.name());
        }
        if (body != null) {
            request.content(body);
        }
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        if (cookies.length > 0) {
            request.cookie(cookies);
        }
        return request.exchange();
    }

    private MvcTestResult post(String path, App app, String body, Cookie... cookies) {
        return send(HttpMethod.POST, path, app, body, null, cookies);
    }

    private static String json(String template, Object... values) {
        return template.replace('\'', '"').formatted(values);
    }

    private MvcTestResult signUp(App app, String email) {
        return post("signup/" + app.id(), null, json("{'email':'%s','password':'%s','name':'Ravi','phoneNumber':'+91%d'}",
                email, PASSWORD, NUMBER.incrementAndGet()));
    }

    private MvcTestResult signIn(App app, String email, String password) {
        return post("signin", app, json("{'email':'%s','password':'%s'}", email, password));
    }

    private static Cookie refreshCookie(MvcTestResult result) {
        Cookie cookie = result.getResponse().getCookie("rider_refresh");
        assertThat(cookie).isNotNull();
        return cookie;
    }

    private static String access(MvcTestResult result, App app) {
        return result.getResponse().getCookie(app.accessCookie()).getValue();
    }

    private static <T> T read(MvcTestResult result, String path) throws Exception {
        return JsonPath.read(result.getResponse().getContentAsString(), path);
    }

    /** The last message sent to this address. */
    private String mailTo(String address, String pattern) {
        ArgumentCaptor<SimpleMailMessage> sent = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mail, timeout(3000).atLeastOnce()).send(sent.capture());
        String text = null;
        for (int i = 0; i < 30 && text == null; i++) {
            ArgumentCaptor<SimpleMailMessage> now = ArgumentCaptor.forClass(SimpleMailMessage.class);
            verify(mail, atLeastOnce()).send(now.capture());
            for (SimpleMailMessage message : now.getAllValues()) {
                Matcher matcher = Pattern.compile(pattern).matcher(message.getText());
                if (message.getTo()[0].equals(address) && matcher.find()) {
                    text = matcher.group(1);
                }
            }
            if (text == null) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException ex) {
                    throw new IllegalStateException(ex);
                }
            }
        }
        assertThat(text).as("message to " + address).isNotNull();
        return text;
    }

    @Test
    void signupSavesTheAccountAndItsEventAndNeverReturnsThePassword() throws Exception {
        MvcTestResult result = signUp(App.DRIVER, "Driver1@Example.com");
        assertThat(result).hasStatus(201);
        assertThat(result).bodyText().doesNotContain(PASSWORD).doesNotContain("$2a$");
        assertThat((String) read(result, "$.email")).isEqualTo("driver1@example.com");
        String payload = db.sql("select payload from outbox where event_key = ?").param(read(result, "$.id").toString()).query(String.class).single();
        assertThat(payload).contains("\"app\":\"DRIVER\"").contains("Ravi");
        assertThat(signUp(App.RIDER, "driver1@example.com")).hasStatus(409);
    }

    @Test
    void tokensAreOnlySentInHttpOnlyCookies() throws Exception {
        signUp(App.RIDER, "cookies@example.com");
        MvcTestResult result = signIn(App.RIDER, "cookies@example.com", PASSWORD);
        assertThat(result).hasStatusOk();
        assertThat(result.getResponse().getHeaders("Set-Cookie")).hasSize(2)
                .allSatisfy(cookie -> assertThat(cookie).contains("HttpOnly", "Secure", "SameSite=Lax", "Path=/rider"));
        assertThat(result.getResponse().getContentAsString()).doesNotContain(access(result, App.RIDER));
        var jwt = decoder.decode(access(result, App.RIDER));
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("RIDER");
        assertThat(jwt.getHeaders()).containsKey("kid").containsEntry("alg", "RS256");
    }

    @Test
    void wrongPasswordUnknownEmailAndWrongAppLookTheSame() throws Exception {
        signUp(App.RIDER, "same@example.com");
        List<MvcTestResult> refused = List.of(signIn(App.RIDER, "same@example.com", "wrong"), signIn(App.RIDER, "nobody@example.com", "wrong"),
                signIn(App.DRIVER, "same@example.com", PASSWORD), signIn(App.ADMIN, "same@example.com", PASSWORD));
        String first = refused.getFirst().getResponse().getContentAsString();
        assertThat(first).contains("Wrong email or password");
        assertThat(refused).allSatisfy(result -> {
            assertThat(result).hasStatus(401);
            assertThat(result.getResponse().getContentAsString()).isEqualTo(first);
        });
    }

    @Test
    void refreshReplacesTheTokenAndReuseEndsTheSession() {
        signUp(App.RIDER, "refresh@example.com");
        Cookie first = refreshCookie(signIn(App.RIDER, "refresh@example.com", PASSWORD));
        MvcTestResult refreshed = post("refresh", App.RIDER, null, first);
        assertThat(refreshed).hasStatus(204);
        Cookie second = refreshCookie(refreshed);
        assertThat(second.getValue()).isNotEqualTo(first.getValue());

        // Straight away it could be a second tab, so the session survives
        assertThat(post("refresh", App.RIDER, null, first)).hasStatus(409);
        Cookie third = refreshCookie(post("refresh", App.RIDER, null, second));

        // Later it can only be a stolen copy
        db.sql("update refresh_token set used_at = used_at - interval 1 minute where used_at is not null").update();
        assertThat(post("refresh", App.RIDER, null, first)).hasStatus(401);
        assertThat(post("refresh", App.RIDER, null, third)).hasStatus(401);
    }

    @Test
    void aRefreshTokenOnlyWorksInItsOwnApp() {
        signUp(App.RIDER, "ownapp@example.com");
        Cookie cookie = refreshCookie(signIn(App.RIDER, "ownapp@example.com", PASSWORD));
        assertThat(post("refresh", App.DRIVER, null, new Cookie("driver_refresh", cookie.getValue()))).hasStatus(401);
    }

    @Test
    void sessionsCanBeListedAndEnded() throws Exception {
        signUp(App.RIDER, "sessions@example.com");
        MvcTestResult phone = signIn(App.RIDER, "sessions@example.com", PASSWORD);
        MvcTestResult laptop = signIn(App.RIDER, "sessions@example.com", PASSWORD);
        String token = access(laptop, App.RIDER);
        MvcTestResult list = send(HttpMethod.GET, "sessions", null, null, token);
        assertThat((List<?>) read(list, "$")).hasSize(2);
        assertThat((List<?>) read(list, "$[?(@.current == true)]")).hasSize(1);
        String other = JsonPath.<List<String>>read(list.getResponse().getContentAsString(), "$[?(@.current == false)].id").getFirst();

        signUp(App.RIDER, "stranger@example.com");
        String stranger = access(signIn(App.RIDER, "stranger@example.com", PASSWORD), App.RIDER);
        assertThat(send(HttpMethod.DELETE, "sessions/" + other, null, null, stranger)).hasStatus(404);
        assertThat(send(HttpMethod.DELETE, "sessions/" + other, null, null, token)).hasStatus(204);
        assertThat(post("refresh", App.RIDER, null, refreshCookie(phone))).hasStatus(401);

        assertThat(send(HttpMethod.DELETE, "sessions", App.RIDER, null, token)).hasStatus(204);
        assertThat(post("refresh", App.RIDER, null, refreshCookie(laptop))).hasStatus(401);
    }

    @Test
    void signingOutEndsTheSession() {
        signUp(App.RIDER, "signout@example.com");
        Cookie cookie = refreshCookie(signIn(App.RIDER, "signout@example.com", PASSWORD));
        assertThat(post("signout", App.RIDER, null, cookie)).hasStatus(204);
        assertThat(post("refresh", App.RIDER, null, cookie)).hasStatus(401);
    }

    @Test
    void suspendedAccountsCannotSignInOrRefresh() {
        signUp(App.RIDER, "suspended@example.com");
        Cookie cookie = refreshCookie(signIn(App.RIDER, "suspended@example.com", PASSWORD));
        db.sql("update user_account set status = 'SUSPENDED' where email = 'suspended@example.com'").update();
        assertThat(signIn(App.RIDER, "suspended@example.com", PASSWORD)).hasStatus(401);
        assertThat(post("refresh", App.RIDER, null, cookie)).hasStatus(401);
    }

    @Test
    void emailLinkWorksOnce() throws Exception {
        signUp(App.RIDER, "verify@example.com");
        String link = json("{'token':'%s'}", mailTo("verify@example.com", "verify-email#token=(\\S+)"));
        assertThat(post("email/verify", null, link)).hasStatus(204);
        assertThat(post("email/verify", null, link)).hasStatus(400);
        MvcTestResult me = send(HttpMethod.GET, "me", null, null, access(signIn(App.RIDER, "verify@example.com", PASSWORD), App.RIDER));
        assertThat((Boolean) read(me, "$.emailVerified")).isTrue();
    }

    @Test
    void messagesAreWrittenInTheLanguageOfThePerson() throws Exception {
        String email = "hindi@example.com";
        assertThat(mvc.post().uri("/api/v1/auth/signup/rider").header("Accept-Language", "hi-IN").contentType(MediaType.APPLICATION_JSON)
                .content(json("{'email':'%s','password':'%s','name':'Asha','phoneNumber':'+91%d'}", email, PASSWORD, NUMBER.incrementAndGet())))
                .hasStatus(201).bodyJson().extractingPath("$.language").isEqualTo("hi");
        assertThat(mailTo(email, "(लिंक खोलें)")).isNotEmpty();
        String token = access(signIn(App.RIDER, email, PASSWORD), App.RIDER);
        assertThat(send(HttpMethod.PUT, "language", null, json("{'language':'xx'}"), token)).hasStatus(400);
        assertThat(send(HttpMethod.PUT, "language", null, json("{'language':'ar'}"), token)).hasStatus(204);
        assertThat(send(HttpMethod.POST, "phone/code", null, null, token)).hasStatus(202);
        assertThat(mailTo("91" + NUMBER.get() + "@sms.local", "رمزك هو ([0-9]{6})")).hasSize(6);
    }

    @Test
    void passwordResetEndsEverySessionAndHidesUnknownEmails() {
        signUp(App.RIDER, "reset@example.com");
        Cookie cookie = refreshCookie(signIn(App.RIDER, "reset@example.com", PASSWORD));
        assertThat(post("password/forgot", App.RIDER, json("{'email':'nobody@example.com'}"))).hasStatus(202);
        assertThat(post("password/forgot", App.RIDER, json("{'email':'reset@example.com'}"))).hasStatus(202);
        String token = mailTo("reset@example.com", "reset-password#token=(\\S+)");
        assertThat(post("password/reset", null, json("{'token':'%s','password':'a-new-password'}", token))).hasStatus(204);
        assertThat(post("refresh", App.RIDER, null, cookie)).hasStatus(401);
        assertThat(signIn(App.RIDER, "reset@example.com", PASSWORD)).hasStatus(401);
        assertThat(signIn(App.RIDER, "reset@example.com", "a-new-password")).hasStatusOk();
    }

    @Test
    void phoneCodeAllowsFiveGuesses() throws Exception {
        MvcTestResult account = signUp(App.RIDER, "phone@example.com");
        String mailbox = ((String) read(account, "$.phoneNumber")).substring(1) + "@sms.local";
        String token = access(signIn(App.RIDER, "phone@example.com", PASSWORD), App.RIDER);
        assertThat(send(HttpMethod.POST, "phone/code", null, null, token)).hasStatus(202);
        String code = mailTo(mailbox, "code is ([0-9]{6})");
        String wrong = code.equals("000000") ? "000001" : "000000";
        for (int i = 0; i < 5; i++) {
            assertThat(send(HttpMethod.POST, "phone/verify", null, json("{'code':'%s'}", wrong), token)).hasStatus(400);
        }
        assertThat(send(HttpMethod.POST, "phone/verify", null, json("{'code':'%s'}", code), token)).hasStatus(400);

        assertThat(send(HttpMethod.POST, "phone/code", null, null, token)).hasStatus(202);
        String next = code;
        for (int i = 0; i < 30 && next.equals(code); i++) {
            Thread.sleep(100);
            next = mailTo(mailbox, "code is ([0-9]{6})");
        }
        assertThat(send(HttpMethod.POST, "phone/verify", null, json("{'code':'%s'}", next), token)).hasStatus(204);
    }

    @Test
    void tenWrongPasswordsLockTheAccountForAWhile() {
        signUp(App.RIDER, "locked@example.com");
        for (int i = 0; i < 10; i++) {
            assertThat(signIn(App.RIDER, "locked@example.com", "wrong")).hasStatus(401);
        }
        assertThat(signIn(App.RIDER, "locked@example.com", PASSWORD)).hasStatus(429);
    }

    @Test
    void adminsNeedASecondFactor() throws Exception {
        String email = "admin@example.com";
        String password = "test-only-password";
        MvcTestResult setup = signIn(App.ADMIN, email, password);
        assertThat((String) read(setup, "$.next")).isEqualTo("SET_UP_TOTP");
        assertThat(setup.getResponse().getHeaders("Set-Cookie")).isEmpty();
        byte[] secret = Totp.fromBase32(read(setup, "$.totpSecret"));
        String challenge = read(setup, "$.challenge");
        // The challenge is not an access token
        assertThat(send(HttpMethod.GET, "me", null, null, challenge)).hasStatus(401);

        long step = Instant.now().getEpochSecond() / 30;
        String code = Totp.code(secret, step);
        String body = json("{'challenge':'%s','code':'%s'}", challenge, code);
        MvcTestResult done = post("signin/totp", null, body);
        assertThat(done).hasStatusOk();
        List<String> recovery = read(done, "$.recoveryCodes");
        assertThat(recovery).hasSize(10);
        assertThat(decoder.decode(access(done, App.ADMIN)).getClaimAsStringList("permissions")).contains("staff:manage", "driver:approve");

        // The same code does not work twice; a recovery code works once
        MvcTestResult again = signIn(App.ADMIN, email, password);
        assertThat((String) read(again, "$.next")).isEqualTo("ENTER_TOTP");
        assertThat(again).bodyText().doesNotContain("totpSecret");
        String next = read(again, "$.challenge");
        assertThat(post("signin/totp", null, json("{'challenge':'%s','code':'%s'}", next, code))).hasStatus(401);
        assertThat(post("signin/totp", null, json("{'challenge':'%s','code':'%s'}", next, recovery.getFirst()))).hasStatusOk();
        String third = read(signIn(App.ADMIN, email, password), "$.challenge");
        assertThat(post("signin/totp", null, json("{'challenge':'%s','code':'%s'}", third, recovery.getFirst()))).hasStatus(401);
        assertThat(db.sql("select totp_secret from user_account where email = ?").param(email).query(String.class).single())
                .doesNotContain(read(setup, "$.totpSecret").toString());
    }

    /** A new member of staff with these roles, as the database sees them. */
    private long staff(String email, String... roles) {
        db.sql("insert into user_account (email, password_hash, created_at) values (?, 'x', utc_timestamp(6))").param(email).update();
        long id = db.sql("select id from user_account where email = ?").param(email).query(Long.class).single();
        for (String role : roles) {
            db.sql("insert into user_role (user_id, role) values (?, ?)").params(id, role).update();
        }
        return id;
    }

    private MvcTestResult manage(HttpMethod method, String path, long actor, String body, String... authorities) {
        return mvc.method(method).uri("/api/v1/auth/" + path).contentType(MediaType.APPLICATION_JSON).content(json(body))
                .with(jwt().jwt(token -> token.subject(Long.toString(actor))).authorities(AuthorityUtils.createAuthorityList(authorities))).exchange();
    }

    private MvcTestResult manageStaff(HttpMethod method, String path, long actor, String body) {
        return manage(method, path, actor, body, "staff:manage", ResourceServerAutoConfiguration.SECOND_FACTOR);
    }

    private List<String> audited(String target) {
        return db.sql("select payload from outbox where topic = 'admin.action' and event_key = ? order by id").param(target).query(String.class).list();
    }

    @Test
    void aFreshCodeIsNeededForRiskyChanges() throws Exception {
        String email = "confirm@example.com";
        staff(email, "SUPER_ADMIN");
        db.sql("update user_account set password_hash = ? where email = ?").params(new BCryptPasswordEncoder().encode(PASSWORD), email).update();
        MvcTestResult setup = signIn(App.ADMIN, email, PASSWORD);
        byte[] secret = Totp.fromBase32(read(setup, "$.totpSecret"));
        long step = Instant.now().getEpochSecond() / 30;
        MvcTestResult done = post("signin/totp", null, json("{'challenge':'%s','code':'%s'}", read(setup, "$.challenge"), Totp.code(secret, step - 1)));
        String token = access(done, App.ADMIN);
        String invite = json("{'email':'new@example.com','roles':['FINANCE']}");
        assertThat(send(HttpMethod.POST, "staff", null, invite, token)).hasStatus(201); // signing in counts as well

        db.sql("update user_session set second_factor_at = utc_timestamp(6) - interval 1 hour").update();
        Cookie refresh = done.getResponse().getCookie("admin_refresh");
        String old = access(post("refresh", App.ADMIN, null, refresh), App.ADMIN);
        String next = json("{'email':'other@example.com','roles':['FINANCE']}");
        assertThat(send(HttpMethod.POST, "staff", null, next, old)).hasStatus(403).bodyJson().extractingPath("$.code").isEqualTo("SECOND_FACTOR_NEEDED");
        assertThat(send(HttpMethod.POST, "confirm", null, json("{'code':'000'}"), old)).hasStatus(400);
        MvcTestResult confirmed = send(HttpMethod.POST, "confirm", null, json("{'code':'%s'}", Totp.code(secret, step)), old);
        assertThat(confirmed).hasStatus(204);
        assertThat(send(HttpMethod.POST, "staff", null, next, access(confirmed, App.ADMIN))).hasStatus(201);
    }

    @Test
    void anInvitedPersonChoosesTheirPassword() {
        long admin = staff("inviter@example.com", "SUPER_ADMIN");
        String body = "{'email':'Invited@example.com','roles':['SUPPORT_AGENT']}";
        assertThat(manage(HttpMethod.POST, "staff", admin, body, "staff:manage")).hasStatus(403);
        assertThat(manageStaff(HttpMethod.POST, "staff", admin, body)).hasStatus(201).bodyJson().isLenientlyEqualTo(json("{'email':'invited@example.com','roles':['SUPPORT_AGENT'],'suspended':false}"));
        assertThat(manageStaff(HttpMethod.POST, "staff", admin, body)).hasStatus(409);
        assertThat(manageStaff(HttpMethod.POST, "staff", admin, "{'email':'a@example.com','roles':['RIDER']}")).hasStatus(422);
        String link = mailTo("invited@example.com", "5175/reset-password#token=(\\S+)");
        assertThat(post("password/reset", null, json("{'token':'%s','password':'%s'}", link, PASSWORD))).hasStatus(204);
        assertThat(signIn(App.ADMIN, "invited@example.com", PASSWORD)).hasStatusOk().bodyJson().extractingPath("$.next").isEqualTo("SET_UP_TOTP");
        assertThat(signIn(App.RIDER, "invited@example.com", PASSWORD)).hasStatus(401);
    }

    @Test
    void nobodyGetsMoreRightsThanTheyHave() {
        long admin = staff("boss@example.com", "SUPER_ADMIN");
        long manager = staff("manager@example.com", "OPS_MANAGER");
        long agent = staff("agent@example.com", "SUPPORT_AGENT");
        db.sql("insert into role_permission values ('OPS_MANAGER', 'staff:manage')").update();
        try {
            assertThat(manageStaff(HttpMethod.PUT, "staff/" + manager + "/roles", manager, "{'roles':['SUPER_ADMIN']}")).hasStatus(403); // their own
            assertThat(manageStaff(HttpMethod.PUT, "staff/" + agent + "/roles", manager, "{'roles':['SUPER_ADMIN']}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "staff/" + agent + "/roles", manager, "{'roles':['FINANCE']}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "staff/" + admin + "/status", manager, "{'suspended':true,'reason':'x'}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "roles/OPS_MANAGER", manager, "{'permissions':['refund:approve']}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "roles/SUPPORT_AGENT", manager, "{'permissions':['ride:view','rider:view','support:handle','refund:approve']}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "roles/SUPER_ADMIN", admin, "{'permissions':[]}")).hasStatus(403);
            assertThat(manageStaff(HttpMethod.PUT, "roles/RIDER", admin, "{'permissions':['ride:view']}")).hasStatus(404);
            assertThat(manageStaff(HttpMethod.PUT, "staff/" + agent + "/roles", manager, "{'roles':['OPS_MANAGER','SUPPORT_AGENT']}")).hasStatusOk();
            assertThat(audited("staff:" + agent)).singleElement().asString().contains("staff.roles", "\"before\":[\"SUPPORT_AGENT\"]", "\"after\":[\"OPS_MANAGER\",\"SUPPORT_AGENT\"]");
        } finally {
            db.sql("delete from role_permission where role = 'OPS_MANAGER' and permission = 'staff:manage'").update();
        }
        assertThat(manageStaff(HttpMethod.PUT, "roles/SUPPORT_AGENT", admin, "{'permissions':['ride:view','rider:view','support:handle','review:moderate']}")).hasStatusOk();
        assertThat(manage(HttpMethod.GET, "roles", admin, "", "staff:manage")).bodyText().contains("review:moderate");
        assertThat(audited("role:SUPPORT_AGENT")).hasSize(1);
        db.sql("delete from role_permission where role = 'SUPPORT_AGENT' and permission = 'review:moderate'").update();
    }

    @Test
    void oneSuperAdminAlwaysRemains() throws Exception {
        long first = staff("last1@example.com", "SUPER_ADMIN");
        long second = staff("last2@example.com", "SUPER_ADMIN");
        List<Long> others = db.sql("select user_id from user_role where role = 'SUPER_ADMIN' and user_id not in (?, ?)").params(first, second).query(Long.class).list();
        db.sql("update user_account set status = 'SUSPENDED' where id in (:ids)").param("ids", others).update();
        try (ExecutorService threads = Executors.newFixedThreadPool(2)) {
            List<Callable<Integer>> both = List.of(
                    () -> manageStaff(HttpMethod.PUT, "staff/" + second + "/roles", first, "{'roles':['FINANCE']}").getResponse().getStatus(),
                    () -> manageStaff(HttpMethod.PUT, "staff/" + first + "/roles", second, "{'roles':['FINANCE']}").getResponse().getStatus());
            assertThat(threads.invokeAll(both).stream().map(Future::resultNow).toList()).containsOnlyOnce(200);
        } finally {
            db.sql("update user_account set status = 'ACTIVE' where id in (:ids)").param("ids", others).update();
        }
    }

    @Test
    void aSuspendedPersonIsSignedOutAndStaysOut() throws Exception {
        MvcTestResult signUp = signUp(App.DRIVER, "stopped@example.com");
        long id = ((Number) read(signUp, "$.id")).longValue();
        Cookie refresh = signIn(App.DRIVER, "stopped@example.com", PASSWORD).getResponse().getCookie("driver_refresh");
        String path = "users/" + id + "/status";
        String stop = "{'suspended':true,'reason':'Unsafe driving'}";
        assertThat(manage(HttpMethod.PUT, path, 1, stop, "rider:manage")).hasStatus(403); // this is a driver
        assertThat(manage(HttpMethod.PUT, path, 1, stop, "driver:approve")).hasStatus(204);
        assertThat(manage(HttpMethod.PUT, path, 1, stop, "driver:approve")).hasStatus(204);
        assertThat(audited("driver:" + id)).singleElement().asString().contains("Unsafe driving", "SUSPENDED");
        assertThat(db.sql("select payload from outbox where topic = 'account.status' and event_key = ?").param(id).query(String.class).list()).singleElement().asString().contains("\"suspended\":true");
        assertThat(post("refresh", App.DRIVER, null, refresh)).hasStatus(401);
        assertThat(signIn(App.DRIVER, "stopped@example.com", PASSWORD)).hasStatus(401);
        assertThat(manage(HttpMethod.PUT, path, 1, "{'suspended':false,'reason':'Talked to them'}", "driver:approve")).hasStatus(204);
        assertThat(signIn(App.DRIVER, "stopped@example.com", PASSWORD)).hasStatusOk();
        assertThat(manage(HttpMethod.PUT, "users/" + staff("notauser@example.com", "FINANCE") + "/status", 1, stop, "driver:approve", "rider:manage")).hasStatus(404);
    }

    @Test
    void driverSignUpCanBeSwitchedOff() {
        doReturn(false).when(flags).isOn(Flag.DRIVER_SIGNUP);
        assertThat(signUp(App.DRIVER, "toolate@example.com")).hasStatus(503);
        assertThat(signUp(App.RIDER, "stillfine@example.com")).hasStatus(201);
    }

    @Test
    void newPeopleAndStaffDoNotBlockEachOther() throws Exception {
        List<Long> users = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            users.add(((Number) read(signUp(App.RIDER, "parallel" + i + "@example.com"), "$.id")).longValue());
        }
        try (ExecutorService threads = Executors.newFixedThreadPool(users.size())) {
            for (int round = 0; round < 10; round++) {
                db.sql("delete from recovery_code where user_id in (:users)").param("users", users).update();
                db.sql("delete from one_time_token where user_id in (:users)").param("users", users).update();
                List<Callable<Integer>> work = users.stream().<Callable<Integer>>map(id -> () -> {
                    tokens.createLink(id, OneTimeTokens.Purpose.SECOND_FACTOR, Duration.ofMinutes(5));
                    return totp.finishSetup(id).size();
                }).toList();
                for (Future<Integer> done : threads.invokeAll(work)) {
                    assertThat(done.get()).isEqualTo(10);
                }
            }
        }
    }

    @Test
    void onlyServicesWithTheSecretGetServiceTokens() {
        assertThat(post("/internal/token", null, null)).hasStatus(401);
        String wrong = Base64.getEncoder().encodeToString("x:wrong".getBytes());
        String right = Base64.getEncoder().encodeToString("x:test-only-service-secret".getBytes());
        assertThat(mvc.post().uri("/internal/token").header("Authorization", "Basic " + wrong)).hasStatus(401);
        assertThat(mvc.post().uri("/internal/token").header("Authorization", "Basic " + right)).hasStatusOk();
    }

    @Test
    void publicKeysDoNotIncludeThePrivatePart() {
        assertThat(mvc.get().uri("/.well-known/jwks.json")).hasStatusOk().bodyText().contains("\"kid\"").doesNotContain("\"d\"").doesNotContain("\"p\"");
    }

    @Test
    void anythingElseNeedsAToken() {
        assertThat(send(HttpMethod.GET, "me", null, null, null)).hasStatus(401).hasContentType(MediaType.APPLICATION_PROBLEM_JSON);
        assertThat(send(HttpMethod.GET, "me", null, null, "a.b.c")).hasStatus(401);
        assertThat(mvc.get().uri("/anything")).hasStatus(401);
    }

    private String token(RSAKey key, Duration untilExpiry) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer("uber-auth").subject("1").issuedAt(now.minusSeconds(3600)).expiresAt(now.plus(untilExpiry))
                .claim("roles", List.of("SUPER_ADMIN")).build();
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)))
                .encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims)).getTokenValue();
    }

    @Test
    void expiredTokensAndTokensSignedByOthersAreRefused() throws Exception {
        signUp(App.RIDER, "expired@example.com");
        RSAKey foreign = new RSAKeyGenerator(2048).generate();
        assertThatCode(() -> decoder.decode(token(keys.current(), Duration.ofMinutes(5)))).doesNotThrowAnyException();
        assertThat(send(HttpMethod.GET, "sessions", null, null, token(keys.current(), Duration.ofMinutes(-2)))).hasStatus(401);
        assertThat(send(HttpMethod.GET, "sessions", null, null, token(foreign, Duration.ofMinutes(5)))).hasStatus(401);
    }
}
