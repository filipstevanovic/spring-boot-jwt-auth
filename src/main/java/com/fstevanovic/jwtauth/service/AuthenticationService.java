package com.fstevanovic.jwtauth.service;

import com.fstevanovic.jwtauth.dto.AuthenticationRequest;
import com.fstevanovic.jwtauth.dto.AuthenticationResponse;
import com.fstevanovic.jwtauth.dto.RegisterRequest;
import com.fstevanovic.jwtauth.dto.Role;
import com.fstevanovic.jwtauth.entity.User;
import com.fstevanovic.jwtauth.exception.EmailAlreadyRegisteredException;
import com.fstevanovic.jwtauth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    /** Registration always creates a regular user; admins are never self-service. */
    public AuthenticationResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new EmailAlreadyRegisteredException();
        }
        var user = User.builder()
                .firstname(request.firstname())
                .lastname(request.lastname())
                .email(request.email())
                .password(passwordEncoder.encode(request.password()))
                .role(Role.USER)
                .build();

        try {
            userRepository.save(user);
        } catch (DataIntegrityViolationException e) {
            // Lost a race with a concurrent registration: the unique constraint is the real guard.
            throw new EmailAlreadyRegisteredException();
        }

        return new AuthenticationResponse(jwtService.generateToken(user));
    }

    public AuthenticationResponse authenticate(AuthenticationRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.email(),
                        request.password()
                )
        );

        var user = userRepository.findByEmail(request.email()).orElseThrow();

        return new AuthenticationResponse(jwtService.generateToken(user));
    }
}
