package io.skycloak.keycloak.verifyemailcode;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.email.EmailException;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.RequiredActionConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Required action that verifies a user's email address with a short numeric code
 * sent via email instead of a verification link.
 */
public class VerifyEmailCodeRequiredAction implements RequiredActionProvider {

    private static final Logger LOG = Logger.getLogger(VerifyEmailCodeRequiredAction.class);

    static final String LOGIN_TEMPLATE = "skycloak-verify-email-code.ftl";
    static final String PARAM_CODE = "code";
    static final String PARAM_RESEND = "resend";

    static final String NOTE_CHALLENGE_EMAIL = "skycloak-verify-email-code-email";

    static final String ATTR_EMAIL = "email";
    static final String ATTR_CODE_LENGTH = "codeLength";
    static final String ATTR_EXPIRATION_MINUTES = "expirationMinutes";
    static final String ATTR_CODE_ACTIVE = "codeActive";

    static final String MSG_MISSING_CODE = "verifyEmailCodeMissing";
    static final String MSG_INVALID_CODE = "verifyEmailCodeInvalid";
    static final String MSG_EXPIRED = "verifyEmailCodeExpired";
    static final String MSG_MAX_ATTEMPTS = "verifyEmailCodeMaxAttempts";
    static final String MSG_ALREADY_USED = "verifyEmailCodeAlreadyUsed";
    static final String MSG_COOLDOWN = "verifyEmailCodeCooldown";
    static final String MSG_SEND_CAP_REACHED = "verifyEmailCodeSendCapReached";
    static final String MSG_SENT = "verifyEmailCodeSent";
    static final String MSG_MISSING_EMAIL = "verifyEmailCodeMissingEmail";
    static final String MSG_EMAIL_CHANGED = "verifyEmailCodeEmailChanged";
    static final String MSG_SEND_FAILED = "verifyEmailCodeSendFailed";

    @FunctionalInterface
    interface EmailSender {
        void send(
                RequiredActionContext context,
                String plainCode,
                VerifyEmailCodeSettings settings) throws EmailException;
    }

    private final Clock clock;
    private final SecureRandom random;
    private final EmailSender emailSender;

    public VerifyEmailCodeRequiredAction() {
        this(
                Clock.systemUTC(),
                new SecureRandom(),
                (context, plainCode, settings) -> VerifyEmailCodeEmail.send(
                        context.getSession(),
                        context.getRealm(),
                        context.getUser(),
                        context.getAuthenticationSession(),
                        plainCode,
                        settings));
    }

    VerifyEmailCodeRequiredAction(Clock clock, SecureRandom random, EmailSender emailSender) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
        this.emailSender = Objects.requireNonNull(emailSender, "emailSender");
    }

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        if (context.getRealm().isVerifyEmail()
                && !context.getUser().isEmailVerified()
                && !isEmailMissing(context.getUser())) {
            context.getUser().addRequiredAction(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID);
        }
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        UserModel user = context.getUser();
        if (user.isEmailVerified()) {
            context.success();
            return;
        }
        VerifyEmailCodeSettings settings = resolveSettings(context);
        if (isEmailMissing(user)) {
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_MISSING_EMAIL);
            context.challenge(buildForm(context, settings, false).setError(MSG_MISSING_EMAIL).createForm(LOGIN_TEMPLATE));
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        Optional<CodeChallenge> existingOpt = CodeChallengeSessionStore.load(authSession);
        long now = nowEpochSeconds();
        if (existingOpt.isPresent()) {
            CodeChallenge existing = existingOpt.get();
            if (!emailMatchesChallenge(authSession, user)) {
                CodeChallengeSessionStore.clear(authSession);
                authSession.removeAuthNote(NOTE_CHALLENGE_EMAIL);
                issueAndSend(context, settings, null, false);
                return;
            }
            if (hasActiveCode(existing, now, settings)) {
                context.challenge(buildForm(context, settings, true).createForm(LOGIN_TEMPLATE));
                return;
            }
        }
        issueAndSend(context, settings, existingOpt.orElse(null), false);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        UserModel user = context.getUser();
        if (user.isEmailVerified()) {
            context.success();
            return;
        }
        VerifyEmailCodeSettings settings = resolveSettings(context);
        if (isEmailMissing(user)) {
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_MISSING_EMAIL);
            context.challenge(buildForm(context, settings, false).setError(MSG_MISSING_EMAIL).createForm(LOGIN_TEMPLATE));
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        CodeChallenge existing = CodeChallengeSessionStore.load(authSession).orElse(null);
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        if (existing != null && !emailMatchesChallenge(authSession, user)) {
            CodeChallengeSessionStore.clear(authSession);
            authSession.removeAuthNote(NOTE_CHALLENGE_EMAIL);
            if ("true".equalsIgnoreCase(formData.getFirst(PARAM_RESEND))) {
                issueAndSend(context, settings, null, true);
                return;
            }
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_EMAIL_CHANGED);
            context.challenge(buildForm(context, settings, false).setError(MSG_EMAIL_CHANGED).createForm(LOGIN_TEMPLATE));
            return;
        }

        if ("true".equalsIgnoreCase(formData.getFirst(PARAM_RESEND))) {
            issueAndSend(context, settings, existing, true);
            return;
        }

        long now = nowEpochSeconds();
        String submittedCode = formData.getFirst(PARAM_CODE);
        if (submittedCode == null || submittedCode.isBlank()) {
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_MISSING_CODE);
            context.challenge(buildForm(context, settings, hasActiveCode(existing, now, settings))
                    .setError(MSG_MISSING_CODE)
                    .createForm(LOGIN_TEMPLATE));
            return;
        }
        if (existing == null) {
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_EXPIRED);
            context.challenge(buildForm(context, settings, false).setError(MSG_EXPIRED).createForm(LOGIN_TEMPLATE));
            return;
        }

        VerifyOutcome outcome = existing.verify(submittedCode, now, settings);
        CodeChallengeSessionStore.save(authSession, outcome.challenge());

        switch (outcome.result()) {
            case VALID -> {
                user.setEmailVerified(true);
                user.removeRequiredAction(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID);
                CodeChallengeSessionStore.clear(authSession);
                authSession.removeAuthNote(NOTE_CHALLENGE_EMAIL);
                VerifyEmailCodeEvents.verified(context.getEvent(), user);
                context.success();
            }
            case INVALID_CODE -> {
                VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_INVALID_CODE);
                context.challenge(buildForm(context, settings, true).setError(MSG_INVALID_CODE).createForm(LOGIN_TEMPLATE));
            }
            case MAX_ATTEMPTS -> {
                VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_MAX_ATTEMPTS);
                context.challenge(buildForm(context, settings, false).setError(MSG_MAX_ATTEMPTS).createForm(LOGIN_TEMPLATE));
            }
            case EXPIRED -> {
                VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_EXPIRED);
                context.challenge(buildForm(context, settings, false).setError(MSG_EXPIRED).createForm(LOGIN_TEMPLATE));
            }
            case ALREADY_USED -> {
                VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_ALREADY_USED);
                context.challenge(buildForm(context, settings, false).setError(MSG_ALREADY_USED).createForm(LOGIN_TEMPLATE));
            }
        }
    }

    private void issueAndSend(
            RequiredActionContext context,
            VerifyEmailCodeSettings settings,
            CodeChallenge existing,
            boolean isResend) {
        RealmModel realm = context.getRealm();
        UserModel user = context.getUser();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        long now = nowEpochSeconds();

        if (existing != null && !existing.canResend(now, settings.resendCooldownSeconds())) {
            long waitSeconds = existing.resendAvailableInSeconds(now, settings.resendCooldownSeconds());
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_COOLDOWN);
            Response response = buildForm(context, settings, hasActiveCode(existing, now, settings))
                    .setError(MSG_COOLDOWN, waitSeconds)
                    .createForm(LOGIN_TEMPLATE);
            context.challenge(response);
            return;
        }

        HourlySendLimiter limiter = new HourlySendLimiter(context.getSession().singleUseObjects(), clock);
        HourlySendLimiter.Reservation reservation = limiter.tryReserve(realm.getId(), user.getId(), settings.maxSendsPerHour());
        if (!reservation.allowed()) {
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_SEND_CAP_REACHED);
            Response response = buildForm(context, settings, hasActiveCode(existing, now, settings))
                    .setError(MSG_SEND_CAP_REACHED)
                    .createForm(LOGIN_TEMPLATE);
            context.challenge(response);
            return;
        }

        String plainCode = VerificationCodeGenerator.generateCode(settings.codeLength(), random);
        CodeChallenge challenge = CodeChallenge.issue(plainCode, now, settings, random);
        try {
            emailSender.send(context, plainCode, settings);
        } catch (EmailException e) {
            limiter.release(reservation.slotKey());
            LOG.warnf(e, "Failed to send verification code email for realm=%s user=%s", realm.getId(), user.getId());
            VerifyEmailCodeEvents.error(context.getEvent(), user, VerifyEmailCodeEvents.REASON_SEND_FAILED);
            Response response = buildForm(context, settings, hasActiveCode(existing, now, settings))
                    .setError(MSG_SEND_FAILED)
                    .createForm(LOGIN_TEMPLATE);
            context.challenge(response);
            return;
        }

        CodeChallengeSessionStore.save(authSession, challenge);
        authSession.setAuthNote(NOTE_CHALLENGE_EMAIL, user.getEmail());
        VerifyEmailCodeEvents.codeSent(context.getEvent(), user);

        LoginFormsProvider form = buildForm(context, settings, true);
        if (isResend) {
            form.setInfo(MSG_SENT, user.getEmail());
        }
        context.challenge(form.createForm(LOGIN_TEMPLATE));
    }

    static VerifyEmailCodeSettings resolveSettings(RequiredActionContext context) {
        RequiredActionConfigModel configModel = context.getConfig();
        Map<String, String> config = configModel == null ? null : configModel.getConfig();
        return VerifyEmailCodeSettings.fromConfig(config);
    }

    private static LoginFormsProvider buildForm(
            RequiredActionContext context,
            VerifyEmailCodeSettings settings,
            boolean codeActive) {
        String email = context.getUser().getEmail() == null ? "" : context.getUser().getEmail();
        return context.form()
                .setAttribute(ATTR_EMAIL, email)
                .setAttribute(ATTR_CODE_LENGTH, settings.codeLength())
                .setAttribute(ATTR_EXPIRATION_MINUTES, VerifyEmailCodeEmail.expirationMinutes(settings.codeTtlSeconds()))
                .setAttribute(ATTR_CODE_ACTIVE, codeActive);
    }

    private static boolean hasActiveCode(CodeChallenge challenge, long now, VerifyEmailCodeSettings settings) {
        return challenge != null && !challenge.isVoid(settings.maxAttempts()) && !challenge.isExpired(now);
    }

    private static boolean emailMatchesChallenge(AuthenticationSessionModel authSession, UserModel user) {
        String challengeEmail = authSession.getAuthNote(NOTE_CHALLENGE_EMAIL);
        String currentEmail = user.getEmail();
        if (challengeEmail == null || challengeEmail.isBlank() || currentEmail == null || currentEmail.isBlank()) {
            return false;
        }
        return challengeEmail.trim().equalsIgnoreCase(currentEmail.trim());
    }

    private static boolean isEmailMissing(UserModel user) {
        String email = user.getEmail();
        return email == null || email.isBlank();
    }

    private long nowEpochSeconds() {
        return clock.millis() / 1000L;
    }

    @Override
    public void close() {
    }
}
