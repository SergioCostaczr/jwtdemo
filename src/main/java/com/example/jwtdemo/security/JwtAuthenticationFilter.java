package com.example.jwtdemo.security;

import com.example.jwtdemo.service.JwtService;
import com.example.jwtdemo.service.UserService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {
                                            // OncePerRequestFilter garante que o filtro execute apenas uma vez por requisição
    private final JwtService jwtService;
    private final UserService userService;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        // 1. Lê o header Authorization
        final String authHeader = request.getHeader("Auhtorization");

        // 2. Se não tem token ou não começa com "Bearer ", deixa passar
        //    (vai cair nas regras de segurança configuradas no SecurityConfig)
        if (authHeader == null || !authHeader.startsWith("Bearer ")){
            filterChain.doFilter(request,response);
            return;
        }

        // 3. Extrai apenas o token (remove o prefixo "Bearer ")
        final String jwt = authHeader.substring(7);

        // 4. Extrai o email do token
        final String userEmail = jwtService.extractUsername(jwt);

        // 5. Se tem email E o usuário não está autenticado nesta requisição
        if (userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null){

            // 6. Busca o usuário do banco
            UserDetails userDetails = userService.loadUserByUsername(userEmail);

            // 7. Valida o token
            if (jwtService.isTokenValid(jwt, userDetails)){

                // 8. Cria o objeto de autenticação
                UsernamePasswordAuthenticationToken authToken =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null,                  // credenciais (null pois já validamos)
                                userDetails.getAuthorities());  // permissões do usuário

                // 9. Adiciona detalhes da requisição HTTP
                authToken.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // 10. REGISTRA o usuário como autenticado no contexto desta requisição
                //     A partir daqui, o Spring Security sabe quem é o usuário
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        // 11. Continua a cadeia de filtros (próximo filtro -> controller)
        filterChain.doFilter(request, response);

    }
}
