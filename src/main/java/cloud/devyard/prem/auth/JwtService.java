package cloud.devyard.prem.auth;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import java.util.Base64;
import java.time.temporal.ChronoUnit;

public class JwtService {

    private final SecretKey signingKey;

    public JwtService() {
        String secret = System.getenv("JWT_SECRET");
        if (secret == null) {
            secret = Base64.getEncoder().encodeToString(
                    "change-me-please-256-bit-key-for-jwt".getBytes()
            );
        }
        signingKey = Keys.hmacShaKeyFor(Base64.getDecoder().decode(secret));
    }

    public String createAccessToken(String userId, String role, long minutes) {
        Instant now = Instant.now();

        return Jwts.builder()
                .subject(userId)
                .claim("role", role)
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(minutes, ChronoUnit.MINUTES)))
                .signWith(signingKey)
                .compact();
    }

    public Jws<Claims> parseToken(String jwt) {
        JwtParser parser = Jwts.parser()
                .verifyWith(signingKey)     // now matches SecretKey
                .build();

        return parser.parseSignedClaims(jwt);
    }
}
