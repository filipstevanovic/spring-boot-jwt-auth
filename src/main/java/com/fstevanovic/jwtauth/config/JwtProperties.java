package com.fstevanovic.jwtauth.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * @param secret     Base64-encoded HMAC key; validated for length when the signing key is built
 * @param expiration lifetime of an issued token
 */
@Validated
@ConfigurationProperties(prefix = "app.jwt")
public record JwtProperties(@NotBlank(message = "app.jwt.secret (JWT_SECRET) must be set") String secret,
                            @NotNull Duration expiration) {
}
