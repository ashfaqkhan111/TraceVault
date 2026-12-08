package com.tracevault.backend.dto;

import java.time.OffsetDateTime;
import java.util.UUID;

import com.tracevault.backend.entity.Notification;

public record NotificationDTO(
        UUID id,
        String title,
        String category,
        String body,
        String actionLabel,
        String targetType,
        UUID targetId,
        boolean read,
        OffsetDateTime createdAt
) {
    public static NotificationDTO from(Notification n) {
        return new NotificationDTO(
                n.getNotificationId(),
                n.getTitle(),
                n.getCategory() == null ? "VERIFICATION" : n.getCategory().name(),
                n.getBody(),
                n.getActionLabel(),
                n.getTargetType() == null ? null : n.getTargetType().name(),
                n.getTargetId(),
                n.isRead(),
                n.getCreatedAt()
        );
    }
}
