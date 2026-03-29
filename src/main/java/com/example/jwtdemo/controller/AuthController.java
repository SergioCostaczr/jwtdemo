package com.example.jwtdemo.controller;

import com.example.jwtdemo.dto.AuthResponse;
import com.example.jwtdemo.dto.LoginRequest;
import com.example.jwtdemo.dto.RegisterRequest;
import com.example.jwtdemo.entity.User;
import com.example.jwtdemo.security.JwtService;
import com.example.jwtdemo.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final UserService userService;
    private final JwtService jwtService;


    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        // 1. Cria o usuário no banco
        User user = userService.register(request);

        // 2. Gera o token JWT para o novo usuário
        String token = jwtService.generateToken(user);

        // 3. Retorna o token (usuário já fica logado ao se registrar)
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new AuthResponse(token, user.getEmail(), user.getRole().name()));
    }



    //Autentica o usuário e retorna um token JWT.
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        // 1. O AuthenticationManager verifica email e senha
        //    Se inválido, lança BadCredentialsException automaticamente
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // 2. Chegou aqui = credenciais válidas. Busca o usuário.
        User user = (User) userService.loadUserByUsername(request.getEmail());

        // 3. Gera e retorna o token JWT
        String token = jwtService.generateToken(user);

        return ResponseEntity.ok(
                new AuthResponse(token, user.getEmail(), user.getRole().name())
        );
    }
}