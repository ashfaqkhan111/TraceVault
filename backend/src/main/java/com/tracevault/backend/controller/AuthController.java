package com.tracevault.backend.controller;

import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;

import jakarta.validation.Valid;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import com.tracevault.backend.dto.ForgetPasswordReset;
import com.tracevault.backend.dto.LoginRequest;
import com.tracevault.backend.dto.RegisterRequest;
import com.tracevault.backend.dto.ResetPasswordRequest;
import com.tracevault.backend.dto.UserResponseDTO;
import com.tracevault.backend.entity.SignInSession;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.repository.UserRepository;
import com.tracevault.backend.service.AuthService;
import com.tracevault.backend.service.LoginService;
import com.tracevault.backend.service.PasswordResetTokenService;
import com.tracevault.backend.service.SignInSessionService;
import com.tracevault.backend.service.UserService;

@RestController
@RequestMapping("/api/auth")
@Validated
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final AuthService authService;
    private final LoginService loginService;
    private final UserRepository userRepository;
    private final SignInSessionService signInSessionService;
    private final UserService userService;
    private final PasswordResetTokenService passwordResetTokenService;

    @Value("${tracevault.frontend-url:http://localhost:8000/frontend/pages}")
    private String frontendUrl;

    private final HttpSessionSecurityContextRepository securityContextRepository =
            new HttpSessionSecurityContextRepository();

    public AuthController(
            AuthService authService,
            LoginService loginService,
            UserRepository userRepository,
            SignInSessionService signInSessionService,
            UserService userService,
            PasswordResetTokenService passwordResetTokenService) {

        this.authService = authService;
        this.loginService = loginService;
        this.userRepository = userRepository;
        this.signInSessionService = signInSessionService;
        this.userService = userService;
        this.passwordResetTokenService = passwordResetTokenService;
    }

    /**
     * The frontend calls this before every POST/PUT/DELETE and sends the
     * token back in the header named in "headerName" (X-XSRF-TOKEN).
     */
    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken token) {
        return Map.of("headerName", token.getHeaderName(), "token", token.getToken());
    }

    /** Who is signed in right now (401 if nobody). */
    @GetMapping("/me")
    public UserResponseDTO me(Authentication authentication) {
        return userService.convertToDTO(userService.getUserByEmail(authentication.getName()));
    }

    @PostMapping("/register")
    public ResponseEntity<UserResponseDTO> register(@Valid @RequestBody RegisterRequest request) {
        UserResponseDTO response = authService.register(request);

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<UserResponseDTO> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        // 1. Verify email and password
        Authentication authentication = loginService.authenticate(request);

        // 2. Create authenticated security context
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        // 3. Save authentication in HTTP session
        securityContextRepository.saveContext(
                context,
                httpRequest,
                httpResponse
        );
        User user = userRepository
                .findByEmailIgnoreCase(request.email().trim())
                .orElseThrow();

        user.setLastSignInAt(OffsetDateTime.now());
        userRepository.save(user);

        String userAgent = httpRequest.getHeader("User-Agent");

        SignInSession signInSession = signInSessionService.recordSignIn(
                user.getUserId(),
                "Unknown",
                userAgent != null ? userAgent : "Unknown",
                httpRequest.getRemoteAddr()
        );

        httpRequest.getSession().setAttribute(
                "TRACEVAULT_SIGN_IN_SESSION_ID",
                signInSession.getSessionId()
        );
        UserResponseDTO response = new UserResponseDTO(
                user.getUserId(),
                user.getAccountCode(),
                user.getFullName(),
                user.getEmail(),
                user.getAccountStatus(),
                user.getCreatedAt(),
                user.getLastSignInAt()
        );

        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) {

        HttpSession session = request.getSession(false);

        if (session != null) {

            Object sessionId = session.getAttribute(
                    "TRACEVAULT_SIGN_IN_SESSION_ID"
            );

            if (sessionId instanceof UUID uuid) {
                signInSessionService.recordSignOut(uuid);
            }

            new SecurityContextLogoutHandler()
                    .logout(request, response, authentication);
        }

        return ResponseEntity.ok(
                Map.of("message", "Logged out successfully")
        );
    }

    /**
     * Always answers the same way, so nobody can find out which emails are registered.
     * Email sending isn't built yet, so the reset link is printed in the backend console.
     */
    @PostMapping("/forgot-password")
    public Map<String, String> forgotPassword(@Valid @RequestBody ForgetPasswordReset request) {
        String token = passwordResetTokenService.createResetTokenForEmail(request.email());
        if (token != null) {
            log.info("[DEV ONLY] Password reset link (valid 15 minutes): {}/reset-password.html?token={}",
                    frontendUrl, token);
        }
        return Map.of("message", "If that email is registered, a reset link has been sent.");
    }

    @PostMapping("/reset-password")
    public Map<String, String> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        passwordResetTokenService.resetPassword(request.token(), request.password());
        return Map.of("message", "Password updated.");
    }
}
