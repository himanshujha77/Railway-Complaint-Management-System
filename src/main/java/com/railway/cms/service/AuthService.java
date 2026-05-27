package com.railway.cms.service;

import com.railway.cms.dto.LoginRequest;
import com.railway.cms.dto.RegisterRequest;
import com.railway.cms.entity.Role;
import com.railway.cms.entity.User;
import com.railway.cms.repository.UserRepository;
import com.railway.cms.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public String register(RegisterRequest request){
        User user = User.builder()
                .name(request.getName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.USER)
                .build();

        userRepository.save(user);
        return "User Registered Successfully";
    }

    public String login(LoginRequest request){
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found!"));

        boolean passwordMatches = passwordEncoder.matches(request.getPassword(), user.getPassword());

        if (!passwordMatches){
            throw new RuntimeException("Invalid Password!");
        }

        return jwtService.generateToken(request.getEmail());
    }
}
