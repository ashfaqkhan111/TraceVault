package com.tracevault.backend.controller;

import java.time.OffsetDateTime;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import com.tracevault.backend.dto.UserResponseDTO;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.enms.AccountStatus;
import com.tracevault.backend.repository.UserRepository;
import com.tracevault.backend.service.UserService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** The signed-in user's own account (used by the Settings and Profile pages). */
@RestController
@RequestMapping("/api/account")
public class AccountController {

    private final UserService userService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AccountController(UserService userService, UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userService = userService;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public record UpdateAccountRequest(String name, String email) {}

    public record ChangePasswordRequest(String current, String next) {}

    @PutMapping
    public UserResponseDTO update(@RequestBody UpdateAccountRequest request, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());

        if (request.email() != null && !request.email().isBlank()
                && !request.email().trim().equalsIgnoreCase(user.getEmail())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Changing your email isn't supported yet.");
        }
        if (request.name() != null) {
            String name = request.name().trim();
            if (name.length() < 2 || name.length() > 255) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter your full name.");
            }
            user.setFullName(name);
        }
        return userService.convertToDTO(userRepository.save(user));
    }

    @PutMapping("/password")
    public Map<String, String> changePassword(@RequestBody ChangePasswordRequest request, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());

        if (request.current() == null || !passwordEncoder.matches(request.current(), user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Your current password is incorrect.");
        }
        if (request.next() == null || request.next().length() < 8) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "New password must contain at least 8 characters.");
        }
        user.setPasswordHash(passwordEncoder.encode(request.next()));
        userRepository.save(user);
        return Map.of("message", "Password changed.");
    }

    /** Deactivates the account (soft delete) and signs the user out. */
    @DeleteMapping
    public ResponseEntity<Void> delete(Authentication authentication,
                                       HttpServletRequest request,
                                       HttpServletResponse response) {
        User user = userService.getUserByEmail(authentication.getName());
        user.setAccountStatus(AccountStatus.INACTIVE);
        user.setDeleteAt(OffsetDateTime.now());
        userRepository.save(user);

        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return ResponseEntity.noContent().build();
    }
}
