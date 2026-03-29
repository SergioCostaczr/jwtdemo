package com.example.jwtdemo.service;

import com.example.jwtdemo.dto.RegisterRequest;
import com.example.jwtdemo.entity.Role;
import com.example.jwtdemo.entity.User;
import com.example.jwtdemo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class UserService implements UserDetailsService { // Interface usada pelo Spring Security para carregar um usuário durante a autenticação

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;


    // Chamado automaticamente pelo Spring Security quando precisa autenticar um usuário.
    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        return userRepository.findByEmail(email)
                .orElseThrow(()-> new UsernameNotFoundException(
                        "Usuário não encontrado com o email: " + email
                ));
    }


    public User register(RegisterRequest registerRequest){
        if (userRepository.existsByEmail(registerRequest.getEmail())){
            throw new RuntimeException("Email já cadastrado");
        }

        User user = User.builder()
                .name(registerRequest.getName())
                .email(registerRequest.getEmail())
                .password(passwordEncoder.encode(registerRequest.getPassword()))
                .role(Role.USER)
                .build();
        return userRepository.save(user);
    }

    public List<User> findAll(){
        return userRepository.findAll();
    }

    public User findById(Long id){
        return userRepository.findById(id).orElseThrow(()-> new RuntimeException("Usuário não encontrado"));
    }

    public User update(Long id,RegisterRequest registerRequest){
        User user = findById(id);
        user.setEmail(registerRequest.getEmail());
        user.setName(registerRequest.getName());

        if (registerRequest.getPassword() != null && !registerRequest.getPassword().isBlank()){
            user.setPassword(passwordEncoder.encode(registerRequest.getPassword()));
        }

        return userRepository.save(user);
    }

    public void delete(Long id){
        userRepository.deleteById(id);
    }

}
