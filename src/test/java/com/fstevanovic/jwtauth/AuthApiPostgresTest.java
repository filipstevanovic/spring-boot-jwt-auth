package com.fstevanovic.jwtauth;

import com.fstevanovic.jwtauth.config.JwtProperties;
import com.fstevanovic.jwtauth.dto.AuthenticationResponse;
import com.fstevanovic.jwtauth.dto.Role;
import com.fstevanovic.jwtauth.entity.User;
import com.fstevanovic.jwtauth.repository.UserRepository;
import com.fstevanovic.jwtauth.service.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.util.UUID;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The whole stack on a real PostgreSQL (Testcontainers): registration, login, bearer-token access,
 * rejection of bad tokens, validation and role-based authorization. Needs a running Docker daemon.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
class AuthApiPostgresTest {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine");

    private static final String PASSWORD = "correct-horse";
    private static final String DEMO = "/api/v1/demo-controller";

    private final JsonMapper json = JsonMapper.builder().build();

    @Autowired
    private WebApplicationContext context;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JwtProperties jwtProperties;
    @Autowired
    private JwtService jwtService;

    @LocalServerPort
    private int port;

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    private static String uniqueEmail() {
        return UUID.randomUUID() + "@example.com";
    }

    private String registerBody(String email, String password) {
        return """
                {"firstname":"Ada","lastname":"Lovelace","email":"%s","password":"%s"}""".formatted(email, password);
    }

    private String register(String email) throws Exception {
        String body = mvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody(email, PASSWORD)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return json.readValue(body, AuthenticationResponse.class).token();
    }

    private User saveUser(String email, Role role) {
        return userRepository.save(User.builder().firstname("A").lastname("B").email(email)
                .password(passwordEncoder.encode(PASSWORD)).role(role).build());
    }

    private String login(String email, String password) throws Exception {
        String body = mvc.perform(post("/api/v1/auth/authenticate").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, password)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readValue(body, AuthenticationResponse.class).token();
    }

    // --- registration and login -------------------------------------------------------------

    @Test
    void registeredUserCanUseTheTokenOnAProtectedEndpoint() throws Exception {
        String token = register(uniqueEmail());

        mvc.perform(get(DEMO).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(content().string("Hello from secured endpoint!"));
    }

    @Test
    void passwordIsStoredHashed() throws Exception {
        String email = uniqueEmail();
        register(email);

        String stored = userRepository.findByEmail(email).orElseThrow().getPassword();

        org.assertj.core.api.Assertions.assertThat(stored).isNotEqualTo(PASSWORD).startsWith("$2");
    }

    @Test
    void loginReturnsAWorkingToken() throws Exception {
        String email = uniqueEmail();
        register(email);

        String token = login(email, PASSWORD);

        mvc.perform(get(DEMO).header("Authorization", "Bearer " + token)).andExpect(status().isOk());
    }

    @Test
    void wrongPasswordAndUnknownEmailGiveTheSame401() throws Exception {
        String email = uniqueEmail();
        register(email);

        var wrongPassword = mvc.perform(post("/api/v1/auth/authenticate").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"%s\",\"password\":\"nope-nope\"}".formatted(email)))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        var unknownEmail = mvc.perform(post("/api/v1/auth/authenticate").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"%s\",\"password\":\"nope-nope\"}".formatted(uniqueEmail())))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();

        org.assertj.core.api.Assertions.assertThat(wrongPassword).isEqualTo(unknownEmail)
                .contains("Invalid credentials");
    }

    @Test
    void registeringTheSameEmailTwiceIsA409() throws Exception {
        String email = uniqueEmail();
        register(email);

        mvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody(email, PASSWORD)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Email is already registered"));
    }

    @Test
    void invalidRegistrationIsA400WithFieldDetails() throws Exception {
        mvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("not-an-email", "short")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Validation failed"))
                .andExpect(jsonPath("$.details", hasItem(containsString("email:"))))
                .andExpect(jsonPath("$.details", hasItem(containsString("password:"))));
    }

    @Test
    void loginWithMissingFieldsIsA400() throws Exception {
        mvc.perform(post("/api/v1/auth/authenticate").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }

    // --- bad tokens are 401, never 500 -------------------------------------------------------

    @Test
    void noTokenIsA401() throws Exception {
        mvc.perform(get(DEMO)).andExpect(status().isUnauthorized());
    }

    @Test
    void malformedTokenIsA401() throws Exception {
        mvc.perform(get(DEMO).header("Authorization", "Bearer not.a.jwt")).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenWithTamperedSignatureIsA401() throws Exception {
        String token = register(uniqueEmail());
        String tampered = token.substring(0, token.length() - 3) + (token.endsWith("AAA") ? "BBB" : "AAA");

        mvc.perform(get(DEMO).header("Authorization", "Bearer " + tampered)).andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenIsA401() throws Exception {
        String email = uniqueEmail();
        User user = saveUser(email, Role.USER);
        JwtService alreadyExpired = new JwtService(
                new JwtProperties(jwtProperties.secret(), Duration.ofSeconds(-60)), Clock.systemUTC());

        mvc.perform(get(DEMO).header("Authorization", "Bearer " + alreadyExpired.generateToken(user)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void validTokenOfADeletedUserIsA401() throws Exception {
        User user = saveUser(uniqueEmail(), Role.USER);
        String token = jwtService.generateToken(user);
        userRepository.delete(user);

        mvc.perform(get(DEMO).header("Authorization", "Bearer " + token)).andExpect(status().isUnauthorized());
    }

    @Test
    void nonBearerAuthorizationHeaderIsIgnored() throws Exception {
        mvc.perform(get(DEMO).header("Authorization", "Basic dXNlcjpwYXNz")).andExpect(status().isUnauthorized());
    }

    // --- roles -------------------------------------------------------------------------------

    @Test
    void regularUserGetsA403OnTheAdminEndpoint() throws Exception {
        String token = register(uniqueEmail());

        mvc.perform(get("/api/v1/admin").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    /**
     * MockMvc skips the servlet container's error dispatch, which once turned this 403 into a 401 on
     * a real server (the /error page itself required authentication). Hence a real HTTP call.
     */
    @Test
    void forbiddenStaysForbiddenOverRealHttp() throws Exception {
        String token = register(uniqueEmail());

        HttpStatusCode status = RestClient.create("http://localhost:" + port).get()
                .uri("/api/v1/admin")
                .header("Authorization", "Bearer " + token)
                .exchange((request, response) -> response.getStatusCode());

        org.assertj.core.api.Assertions.assertThat(status.value()).isEqualTo(403);
    }

    @Test
    void adminCanUseTheAdminEndpoint() throws Exception {
        String email = uniqueEmail();
        saveUser(email, Role.ADMIN);

        mvc.perform(get("/api/v1/admin").header("Authorization", "Bearer " + login(email, PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(content().string("Hello from admin endpoint!"));
    }

    @Test
    void selfRegistrationCannotCreateAnAdmin() throws Exception {
        String email = uniqueEmail();
        mvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"firstname\":\"A\",\"lastname\":\"B\",\"email\":\"%s\",\"password\":\"%s\",\"role\":\"ADMIN\"}"
                        .formatted(email, PASSWORD))).andExpect(status().isCreated());

        org.assertj.core.api.Assertions.assertThat(userRepository.findByEmail(email).orElseThrow().getRole())
                .isEqualTo(Role.USER);
    }

    @Test
    void healthEndpointIsPublic() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }
}
