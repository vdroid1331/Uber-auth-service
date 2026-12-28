package com.example.uberprojectauthservice;

import com.example.websupport.ServiceUnavailableException;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestDatabase.class)
class AuthApiTest {

    @Autowired
    private MockMvcTester mvc;
    @Autowired
    private UserAccountRepository accounts;
    @MockitoBean
    private EntityClient entityClient;

    private MvcTestResult post(String path, String json) {
        return mvc.post().uri("/api/v1/auth/" + path).contentType(MediaType.APPLICATION_JSON).content(json).exchange();
    }

    private MvcTestResult signUp(String email) {
        return post("signup/passenger", """
                {"email":"%s","password":"long-enough","name":"Ravi","phoneNumber":"98"}""".formatted(email));
    }

    private MvcTestResult signIn(String email, String password) {
        return post("signin/passenger", """
                {"email":"%s","password":"%s"}""".formatted(email, password));
    }

    @Test
    void signupNeverReturnsThePassword() {
        MvcTestResult result = signUp("a@example.com");
        assertThat(result).hasStatus(201);
        assertThat(result).bodyText().doesNotContain("password").doesNotContain("$2a$");
    }

    @Test
    void anEmailCanOnlyBeUsedOnce() {
        assertThat(signUp("b@example.com")).hasStatus(201);
        assertThat(signUp("b@example.com")).hasStatus(409);
    }

    @Test
    void noAccountIsLeftBehindWhenTheProfileCannotBeCreated() {
        when(entityClient.saveRider(any(), any())).thenThrow(new ServiceUnavailableException("entity", null));
        assertThat(signUp("c@example.com")).hasStatus(503);
        assertThat(accounts.findByEmail("c@example.com")).isEmpty();
    }

    @Test
    void wrongPasswordAndUnknownEmailLookTheSame() throws Exception {
        signUp("d@example.com");
        MvcTestResult wrong = signIn("d@example.com", "not-the-password");
        MvcTestResult unknown = signIn("nobody@example.com", "not-the-password");
        assertThat(wrong).hasStatus(401);
        assertThat(unknown).hasStatus(401);
        assertThat(wrong.getResponse().getContentAsString()).isNotEmpty()
                .isEqualTo(unknown.getResponse().getContentAsString());
    }

    @Test
    void theCookieFromSigninIsAccepted() {
        signUp("e@example.com");
        Cookie cookie = signIn("e@example.com", "long-enough").getResponse().getCookie("JwtToken");
        assertThat(cookie).isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(mvc.get().uri("/api/v1/auth/validate").cookie(cookie)).hasStatusOk();
    }

    @Test
    void missingOrForgedTokensAreRejected() {
        assertThat(mvc.get().uri("/api/v1/auth/validate")).hasStatus(401);
        assertThat(mvc.get().uri("/api/v1/auth/validate").cookie(new Cookie("JwtToken", "a.b.c"))).hasStatus(401);
    }
}
