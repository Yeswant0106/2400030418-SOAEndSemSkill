package com.example.jwtvalidation;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.Test;
import java.util.Date;
import static org.junit.jupiter.api.Assertions.*;

class JwtValidationApplicationTest {
    private final javax.crypto.SecretKey key = Jwts.SIG.HS256.key().build();

    @Test
    void verifiesSignedSubject() {
        String token = Jwts.builder().subject("student").signWith(key).compact();
        var parsed = Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
        assertEquals("student", parsed.getPayload().getSubject());
    }

    @Test
    void rejectsExpiredToken() {
        String token = Jwts.builder().expiration(new Date(1000)).signWith(key).compact();
        var parser = Jwts.parser().verifyWith(key).build();
        assertThrows(ExpiredJwtException.class, () -> parser.parseSignedClaims(token));
    }

    @Test
    void rejectsUntrustedSigner() {
        String token = Jwts.builder().subject("student").signWith(key).compact();
        var parser = Jwts.parser().verifyWith(Jwts.SIG.HS256.key().build()).build();
        assertThrows(SignatureException.class, () -> parser.parseSignedClaims(token));
    }
}
