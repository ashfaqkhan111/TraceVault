package com.tracevault.backend.controller;

import java.time.OffsetDateTime;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import com.tracevault.backend.dto.UserResponseDTO;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.entity.UserSettings;
import com.tracevault.backend.enms.AccountStatus;
import com.tracevault.backend.enms.NotificationCategory;
import com.tracevault.backend.enms.NotificationTargetType;
import com.tracevault.backend.repository.UserRepository;
import com.tracevault.backend.service.NotificationService;
import com.tracevault.backend.service.UserService;
import com.tracevault.backend.service.UserSettingService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** The signed-in user's own account (used by the Settings and Profile pages). */
@RestController
@RequestMapping("/api/account")
public class AccountController {

    private final UserService userService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final UserSettingService userSettingService;
    private final NotificationService notificationService;

    public AccountController(UserService userService,
                             UserRepository userRepository,
                             PasswordEncoder passwordEncoder,
                             UserSettingService userSettingService,
                             NotificationService notificationService) {
        this.userService = userService;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.userSettingService = userSettingService;
        this.notificationService = notificationService;
    }

    private static final Pattern PHOTO_DATA_URL = Pattern.compile("^data:image/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$");
    private static final int MAX_PHOTO_LENGTH = 3_000_000;

    public record UpdateAccountRequest(String name, String email, String photo, Boolean removePhoto) {}

    public record ChangePasswordRequest(String current, String next) {}

    public record AccountSettingsDTO(boolean pushEnabled, boolean emailEnabled, boolean verificationUpdates) {
        static AccountSettingsDTO from(UserSettings s) {
            return new AccountSettingsDTO(s.isPushEnabled(), s.isEmailEnabled(), s.isVerificationUpdates());
        }
    }

    @GetMapping("/settings")
    public AccountSettingsDTO getSettings(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return AccountSettingsDTO.from(userSettingService.getOrCreateUserSettings(user.getUserId()));
    }

    @PutMapping("/settings")
    public AccountSettingsDTO updateSettings(@RequestBody AccountSettingsDTO request, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        UserSettings updated = userSettingService.updateUserSettings(
                user.getUserId(), request.pushEnabled(), request.emailEnabled(), request.verificationUpdates());
        return AccountSettingsDTO.from(updated);
    }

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
        if (Boolean.TRUE.equals(request.removePhoto())) {
            user.setProfilePhoto(null);
        } else if (request.photo() != null) {
            String rawPhoto = request.photo().trim();
            if (rawPhoto.isEmpty()) {
                user.setProfilePhoto(null);
            } else {
                if (!PHOTO_DATA_URL.matcher(rawPhoto).matches()) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Profile photo must be a valid JPG, PNG, or WebP image.");
                }
                if (rawPhoto.length() > MAX_PHOTO_LENGTH) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Profile photo is too large (max 2 MB).");
                }
                user.setProfilePhoto(rawPhoto);
            }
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
        notificationService.createNotification(
                user.getUserId(),
                NotificationCategory.SECURITY,
                "Password changed successfully",
                "Your TraceVault account password was updated. If this wasn't you, reset it immediately.",
                "Account Settings",
                NotificationTargetType.ACCOUNT,
                user.getUserId());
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
