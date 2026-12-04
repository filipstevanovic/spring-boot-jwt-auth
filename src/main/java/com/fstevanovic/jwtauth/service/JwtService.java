package com.fstevanovic.jwtauth.service;

import com.fstevanovic.jwtauth.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Clock;
import java.util.Date;
import java.util.Map;
import java.util.function.Function;

/**
 * Issues and verifies HS256 tokens. Every parse failure (bad signature, expiry, malformed input)
 * surfaces as a {@link JwtException}, which the authentication filter turns into "not authenticated".
 */
@Service
public class JwtService {

    private static final int MIN_KEY_BYTES = 32;

    private final SecretKey signingKey;
    private final JwtProperties properties;
    private final Clock clock;

    public JwtService(JwtProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
        this.signingKey = buildKey(properties.secret());
    }

    private static SecretKey buildKey(String base64Secret) {
        byte[] bytes;
        try {
            bytes = Decoders.BASE64.decode(base64Secret.strip());
        } catch (RuntimeException e) {
            throw new IllegalStateException("app.jwt.secret must be valid Base64", e);
        }
        if (bytes.length < MIN_KEY_BYTES) {
            throw new IllegalStateException("app.jwt.secret must decode to at least " + MIN_KEY_BYTES
                    + " bytes (generate one with: openssl rand -base64 32)");
        }
        return Keys.hmacShaKeyFor(bytes);
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(Map.of(), userDetails);
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        long now = clock.millis();
        return Jwts.builder()
                .claims(extraClaims)
                .subject(userDetails.getUsername())
                .issuedAt(new Date(now))
                .expiration(new Date(now + properties.expiration().toMillis()))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /** @throws JwtException if the token is malformed, unsigned, tampered with or expired */
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public <T> T extractClaim(String token, Function<Claims, T> resolver) {
        return resolver.apply(parse(token));
    }

    /** @throws JwtException if the token cannot be verified */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        return extractUsername(token).equals(userDetails.getUsername());
    }

    private Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .clock(() -> new Date(clock.millis()))
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
