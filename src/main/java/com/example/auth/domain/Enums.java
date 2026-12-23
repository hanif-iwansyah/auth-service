package com.example.auth.domain;

public final class Enums {

    private Enums() {}

    public enum UserStatus {
        PENDING_VERIFICATION,
        ACTIVE,
        LOCKED_BY_ADMIN
    }

    public enum Role {
        USER,
        ADMIN
    }

    public enum OneTimeTokenPurpose {
        EMAIL_VERIFICATION,
        PASSWORD_RESET
    }

    public enum SigningKeyStatus {
        ACTIVE,
        RETIRED
    }

    public enum AuditEventType {
        USER_REGISTERED,
        REGISTRATION_ATTEMPT_EXISTING_EMAIL,
        EMAIL_VERIFIED,
        LOGIN_SUCCEEDED,
        LOGIN_FAILED,
        ACCOUNT_LOCKED,
        MFA_CHALLENGE_ISSUED,
        MFA_VERIFIED,
        MFA_FAILED,
        MFA_ENABLED,
        MFA_DISABLED,
        PASSWORD_CHANGED,
        PASSWORD_RESET_REQUESTED,
        PASSWORD_RESET_COMPLETED,
        TOKEN_REFRESHED,
        REFRESH_REUSE_DETECTED,
        LOGOUT,
        LOGOUT_ALL,
        SESSION_REVOKED,
        ADMIN_LOCKED,
        ADMIN_UNLOCKED
    }

    public enum AuditOutcome {
        SUCCESS,
        FAILURE
    }

    public enum OutboxTopic {
        AUTH_EVENTS("auth.events.v1"),
        AUTH_NOTIFICATIONS("auth.notifications.v1");

        private final String topicName;

        OutboxTopic(String topicName) {
            this.topicName = topicName;
        }

        public String getTopicName() {
            return topicName;
        }
    }
}
