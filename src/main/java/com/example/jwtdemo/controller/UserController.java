package com.example.jwtdemo.controller;

import com.example.jwtdemo.dto.RegisterRequest;
import com.example.jwtdemo.entity.User;
import com.example.jwtdemo.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    // Apenas ADMIN pode ver todos os usuários.
    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")  // <- Segurança por anotação
    public ResponseEntity<List<User>> findAll() {
        return ResponseEntity.ok(userService.findAll());
    }

    // Qualquer usuário autenticado pode ver.
    @GetMapping("/{id}")
    public ResponseEntity<User> findById(@PathVariable Long id) {
        return ResponseEntity.ok(userService.findById(id));
    }

    // @AuthenticationPrincipal injeta o usuário do token JWT
    @GetMapping("/me")
    public ResponseEntity<UserDetails> getCurrentUser(
            @AuthenticationPrincipal UserDetails currentUser) {
        return ResponseEntity.ok(currentUser);
    }


    @PutMapping("/{id}")
    public ResponseEntity<User> update(
            @PathVariable Long id,
            @Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.ok(userService.update(id, request));
    }


    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        userService.delete(id);
        return ResponseEntity.noContent().build();
    }
}