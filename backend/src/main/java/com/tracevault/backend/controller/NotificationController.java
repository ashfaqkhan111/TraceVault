package com.tracevault.backend.controller;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import com.tracevault.backend.dto.NotificationDTO;
import com.tracevault.backend.entity.Notification;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.enms.NotificationCategory;
import com.tracevault.backend.enms.NotificationTargetType;
import com.tracevault.backend.service.NotificationService;
import com.tracevault.backend.service.UserService;

@RestController 
@RequestMapping ("/api/notifications")
public class NotificationController {

    public final NotificationService notificationService;
    private final UserService userService;

    public NotificationController(NotificationService notificationService, UserService userService){
        this.notificationService = notificationService;
        this.userService = userService;
    }

    /* ---------- Signed-in user notification endpoints (used by frontend) ---------- */

    @GetMapping("/me")
    public Map<String, Object> myNotifications(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        List<NotificationDTO> items = notificationService.getUserNotifications(user.getUserId()).stream()
                .sorted(Comparator.comparing(Notification::getCreatedAt).reversed())
                .map(NotificationDTO::from)
                .toList();
        long unread = items.stream().filter(n -> !n.read()).count();
        return Map.of("items", items, "unreadCount", unread);
    }

    @GetMapping("/me/unread-count")
    public Map<String, Long> myUnreadCount(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return Map.of("unreadCount", notificationService.countUnreadNotifications(user.getUserId()));
    }

    @PutMapping("/{notificationId}/read")
    public NotificationDTO markMineAsRead(@PathVariable UUID notificationId, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return NotificationDTO.from(notificationService.markAsRead(notificationId, user.getUserId()));
    }

    @PutMapping("/me/read-all")
    public Map<String, String> markAllMineAsRead(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        notificationService.markAllAsRead(user.getUserId());
        return Map.of("message", "All notifications marked as read.");
    }

    @PostMapping ("/user/{userId}")
    public Notification createNotification(@PathVariable UUID userId,
                                           @RequestParam NotificationCategory category,
                                           @RequestParam String title,
                                           @RequestParam String body,
                                           @RequestParam (required = false) String actionLabel,
                                           @RequestParam (required = false) NotificationTargetType targetType,
                                           @RequestParam (required = false) UUID targetId){

                    return notificationService.createNotification(userId, category, title, body, actionLabel, targetType, targetId);
                                           }
    @GetMapping ("/user/{user_id}")
    public List<Notification> getUserNotifications(@PathVariable("user_id") UUID userId){
        return notificationService.getUserNotifications(userId);
    }

    @GetMapping ("/user/{user_id}/unread")
    public List<Notification> getUnreadNotification(@PathVariable("user_id") UUID userId){
        return notificationService.getUnreadNotifications(userId);
    }

    @GetMapping ("/user/{user_id}/unread/count")
    public long countUnreadNotifications(@PathVariable("user_id") UUID userId){
        return notificationService.countUnreadNotifications(userId);
    }

    @PutMapping ("/{notificationId}/user/{userId}/read")
    public Notification markAsRead(@PathVariable UUID notificationId, @PathVariable UUID userId){
        return notificationService.markAsRead(notificationId, userId);
    }

    @PutMapping ("/user/{userId}/read-all")
    public String markAllAsRead(@PathVariable UUID userId){
        notificationService.markAllAsRead(userId);

        return "All notification marked as read.";
    }

    @DeleteMapping ("/{notificationId}/user/{userId}")
    public String deleteNotification(@PathVariable UUID notificationId, @PathVariable UUID userId){
        notificationService.deleteNotification(notificationId, userId);

        return "Notification deleted successfully.";
    }
    
}
