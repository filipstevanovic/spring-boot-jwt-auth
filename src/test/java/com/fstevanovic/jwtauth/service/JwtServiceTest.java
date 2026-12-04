package com.fstevanovic.jwtauth.service;

import com.fstevanovic.jwtauth.config.JwtProperties;
import com.fstevanovic.jwtauth.dto.Role;
import com.fstevanovic.jwtauth.entity.User;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private static final String SECRET = "dGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24hIQ==";
    private static final String OTHER_SECRET = "b3RoZXItdGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2Q=";
    private static final Instant START = Instant.parse("2026-01-01T10:00:00Z");

    private final User alice = User.builder().email("alice@example.com").password("x").role(Role.USER).build();
    private final User bob = User.builder().email("bob@example.com").password("x").role(Role.USER).build();

    private static JwtService service(String secret, Duration expiration, Instant now) {
        return new JwtService(new JwtProperties(secret, expiration), Clock.fixed(now, ZoneOffset.UTC));
    }

    @Test
    void tokenRoundTripsTheSubject() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), START);

        String token = jwt.generateToken(alice);

        assertThat(jwt.extractUsername(token)).isEqualTo("alice@example.com");
        assertThat(jwt.isTokenValid(token, alice)).isTrue();
    }

    @Test
    void extraClaimsAreIncluded() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), START);

        String token = jwt.generateToken(Map.of("tenant", "acme"), alice);

        String tenant = jwt.extractClaim(token, claims -> claims.get("tenant", String.class));

        assertThat(tenant).isEqualTo("acme");
    }

    @Test
    void tokenIsNotValidForAnotherUser() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), START);

        assertThat(jwt.isTokenValid(jwt.generateToken(alice), bob)).isFalse();
    }

    @Test
    void tokenExpiresAfterTheConfiguredLifetime() {
        String token = service(SECRET, Duration.ofMinutes(5), START).generateToken(alice);

        JwtService later = service(SECRET, Duration.ofMinutes(5), START.plus(Duration.ofMinutes(6)));

        assertThatThrownBy(() -> later.extractUsername(token)).isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    void tokenIsStillValidJustBeforeExpiry() {
        String token = service(SECRET, Duration.ofMinutes(5), START).generateToken(alice);

        JwtService later = service(SECRET, Duration.ofMinutes(5), START.plus(Duration.ofMinutes(4)));

        assertThat(later.extractUsername(token)).isEqualTo("alice@example.com");
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() {
        String forged = service(OTHER_SECRET, Duration.ofMinutes(5), START).generateToken(alice);

        assertThatThrownBy(() -> service(SECRET, Duration.ofMinutes(5), START).extractUsername(forged))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void tamperedPayloadIsRejected() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), START);
        String[] parts = jwt.generateToken(alice).split("\\.");
        String forgedPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"sub\":\"bob@example.com\",\"exp\":4102444800}".getBytes());

        String tampered = parts[0] + "." + forgedPayload + "." + parts[2];

        assertThatThrownBy(() -> jwt.extractUsername(tampered)).isInstanceOf(JwtException.class);
    }

    @Test
    void garbageIsRejected() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), START);

        assertThatThrownBy(() -> jwt.extractUsername("not-a-jwt")).isInstanceOf(JwtException.class);
    }

    @Test
    void shortSecretIsRefusedAtStartup() {
        // 16 bytes: too short for HS256
        assertThatThrownBy(() -> service("MDEyMzQ1Njc4OWFiY2RlZg==", Duration.ofMinutes(5), START))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 bytes");
    }

    @Test
    void secretThatIsNotBase64IsRefusedAtStartup() {
        assertThatThrownBy(() -> service("***not base64***", Duration.ofMinutes(5), START))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Base64");
    }
}
