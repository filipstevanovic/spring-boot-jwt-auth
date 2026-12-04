package com.fstevanovic.jwtauth.config;

import com.fstevanovic.jwtauth.service.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/** The application must not start with a missing or unusable signing key. */
class JwtPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(ClockConfig.class, JwtService.class);

    @Test
    void startsWithAValidSecretAndParsesTheExpiration() {
        runner.withPropertyValues(
                        "app.jwt.secret=dGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24hIQ==",
                        "app.jwt.expiration=2h")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(JwtProperties.class).expiration()).isEqualTo(Duration.ofHours(2));
                });
    }

    @Test
    void failsWithoutASecret() {
        runner.withPropertyValues("app.jwt.secret=", "app.jwt.expiration=5m")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void failsWithATooShortSecret() {
        runner.withPropertyValues("app.jwt.secret=c2hvcnQ=", "app.jwt.expiration=5m")
                .run(context -> assertThat(context).hasFailed());
    }
}
