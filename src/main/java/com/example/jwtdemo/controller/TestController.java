package com.example.jwtdemo.controller;


import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class TestController {

    // Qualquer pessoa acessa — sem token necessário.
    @GetMapping("/public")
    public ResponseEntity<String> publicEndpoint() {
        return ResponseEntity.ok("Rota pública! Qualquer um pode acessar.");
    }

    // Apenas usuários com token JWT válido acessam.
    @GetMapping("/private")
    public ResponseEntity<String> privateEndpoint(
            @AuthenticationPrincipal UserDetails user) {
        return ResponseEntity.ok(
                "Rota privada! Olá, " + user.getUsername() + ". Token válido!"
        );
    }

    // Apenas usuários com role ADMIN acessam.
    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> adminEndpoint() {
        return ResponseEntity.ok("Área do administrador. Acesso restrito!");
    }
}
