package io.skycloak.keycloak.verifyemailcode;

import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.UserModel;

/**
 * Emits Keycloak events for the email verification code required action.
 * Every event identifies {@code skycloak-verify-email-code} in its details, errors include
 * a reason detail, and verification codes are never attached to any event.
 */
final class VerifyEmailCodeEvents {

    static final String DETAIL_ACTION = "action";
    static final String DETAIL_REASON = "reason";

    static final String REASON_INVALID_CODE = "invalid_code";
    static final String REASON_EXPIRED = "expired";
    static final String REASON_MAX_ATTEMPTS = "max_attempts";
    static final String REASON_ALREADY_USED = "already_used";
    static final String REASON_COOLDOWN = "cooldown";
    static final String REASON_SEND_CAP_REACHED = "send_cap_reached";
    static final String REASON_MISSING_CODE = "missing_code";
    static final String REASON_MISSING_EMAIL = "missing_email";
    static final String REASON_EMAIL_CHANGED = "email_changed";
    static final String REASON_SEND_FAILED = "send_failed";

    private VerifyEmailCodeEvents() {
    }

    static void codeSent(EventBuilder event, UserModel user) {
        if (event == null) {
            return;
        }
        EventBuilder builder = event.clone()
                .event(EventType.SEND_VERIFY_EMAIL)
                .user(user)
                .detail(DETAIL_ACTION, VerifyEmailCodeRequiredActionFactory.PROVIDER_ID);
        putEmail(builder, user);
        builder.success();
    }

    static void verified(EventBuilder event, UserModel user) {
        if (event == null) {
            return;
        }
        EventBuilder builder = event.clone()
                .event(EventType.VERIFY_EMAIL)
                .user(user)
                .detail(DETAIL_ACTION, VerifyEmailCodeRequiredActionFactory.PROVIDER_ID);
        putEmail(builder, user);
        builder.success();
    }

    static void error(EventBuilder event, UserModel user, String reason) {
        if (event == null) {
            return;
        }
        EventBuilder builder = event.clone()
                .event(EventType.VERIFY_EMAIL_ERROR)
                .user(user)
                .detail(DETAIL_ACTION, VerifyEmailCodeRequiredActionFactory.PROVIDER_ID)
                .detail(DETAIL_REASON, reason);
        putEmail(builder, user);
        builder.error(reason);
    }

    private static void putEmail(EventBuilder builder, UserModel user) {
        if (user != null && user.getEmail() != null && !user.getEmail().isBlank()) {
            builder.detail(Details.EMAIL, user.getEmail());
        }
    }
}
