package com.example.jwtdemo.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JwtService {

    @Value("${jwt.secret-key}")
    private String secretKey;

    @Value("${jwt.expiration}")
    private long jwtExpiration;

     //Gera um token JWT para o usuário informado.
     //Chamado quando o usuário faz login com sucesso.
    public String generateToken(UserDetails userDetails){
        return generateToken(new HashMap<>(), userDetails);
    }

    // Gera token com claims extras
    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails){
        return Jwts.builder()
                .claims(extraClaims)
                .subject(userDetails.getUsername()) // email do usuário
                .issuedAt(new Date())               // data de crição
                .expiration(new Date(System.currentTimeMillis() + jwtExpiration)) // expiração
                .signWith(getSigningKey())          // assina com chave secreta
                .compact();
    }

    // Validação do Token

    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String tokenUsername = extractUsername(token);
        // Token é válido se: pertence ao usuário E não está expirado
        return tokenUsername.equals(userDetails.getUsername()) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // Extração de informações do Token

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Método genérico para extrair qualquer claim do token.
     */
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // Extração e validação
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey()) // valida o token com a assinatura
                .build()
                // Separa o token em header + payload + signature, e recalcula a assinatura usando a nossa chave secreta.
                // Se a assinatura for inválida, explode aqui.
                .parseSignedClaims(token)
                .getPayload();
    }

    // Chave de assinatura

    /**
     * Converte a chave secreta (string Base64) em um objeto SecretKey.
     * O algoritmo HMAC-SHA256 é seguro e amplamente usado.
     */
    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
