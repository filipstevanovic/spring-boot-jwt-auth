package com.fstevanovic.jwtauth.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/** Registers the JWT properties and a {@link Clock} so token expiry can be tested without sleeping. */
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
