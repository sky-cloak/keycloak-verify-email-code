package io.skycloak.keycloak.verifyemailcode;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;
import java.util.stream.Stream;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventStoreProvider;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionConfigModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.tracing.NoopTracingProvider;
import org.keycloak.tracing.TracingProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class VerifyEmailCodeRequiredActionTest {

    @Test
    void evaluateTriggersAddsActionOnlyWhenVerifyEmailOnAndUserUnverified() {
        TestHarness onUnverified = new TestHarness(true, false, "alice@example.test", Map.of());
        onUnverified.action.evaluateTriggers(onUnverified.context());
        assertTrue(onUnverified.requiredActions.contains(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID));

        TestHarness offUnverified = new TestHarness(false, false, "alice@example.test", Map.of());
        offUnverified.action.evaluateTriggers(offUnverified.context());
        assertTrue(offUnverified.requiredActions.isEmpty());

        TestHarness onVerified = new TestHarness(true, true, "alice@example.test", Map.of());
        onVerified.action.evaluateTriggers(onVerified.context());
        assertTrue(onVerified.requiredActions.isEmpty());

        TestHarness onMissingEmail = new TestHarness(true, false, "   ", Map.of());
        onMissingEmail.action.evaluateTriggers(onMissingEmail.context());
        assertTrue(onMissingEmail.requiredActions.isEmpty());

        TestHarness onNullEmail = new TestHarness(true, false, null, Map.of());
        onNullEmail.action.evaluateTriggers(onNullEmail.context());
        assertTrue(onNullEmail.requiredActions.isEmpty());
    }

    @Test
    void challengeAndValidSubmissionKeepCodeOutOfSessionAndEvents() {
        TestHarness h = new TestHarness(true, false, "alice@example.test", Map.of());
        h.action.requiredActionChallenge(h.context());

        assertEquals(1, h.sentCodes.size());
        String plainCode = h.sentCodes.get(0);
        assertEquals(6, plainCode.length());
        assertFalse(h.authNotes.containsValue(plainCode));
        assertTrue(h.authNotes.containsKey(CodeChallengeSessionStore.NOTE_HASH));
        assertTrue(h.authNotes.containsKey(CodeChallengeSessionStore.NOTE_SALT));
        assertEquals(VerifyEmailCodeRequiredAction.LOGIN_TEMPLATE, h.lastTemplate);

        assertEquals(1, h.events.size());
        Event sentEvent = h.events.get(0);
        assertEquals(EventType.SEND_VERIFY_EMAIL, sentEvent.getType());
        assertEquals(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID, sentEvent.getDetails().get(VerifyEmailCodeEvents.DETAIL_ACTION));
        assertFalse(sentEvent.getDetails().containsValue(plainCode));

        // Submitting the challenge again while valid must not send a second email.
        h.action.requiredActionChallenge(h.context());
        assertEquals(1, h.sentCodes.size());

        // Submit the right code.
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, plainCode);
        h.action.processAction(h.context());

        assertTrue(h.emailVerified);
        assertTrue(h.succeeded);
        assertTrue(h.authNotes.isEmpty());
        assertFalse(h.requiredActions.contains(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID));

        assertEquals(2, h.events.size());
        Event verifiedEvent = h.events.get(1);
        assertEquals(EventType.VERIFY_EMAIL, verifiedEvent.getType());
        assertEquals(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID, verifiedEvent.getDetails().get(VerifyEmailCodeEvents.DETAIL_ACTION));
        assertFalse(verifiedEvent.getDetails().containsValue(plainCode));
    }

    @Test
    void sendWrongTryResendAndValidSubmissionKeepCodesOutOfLogs() {
        Logger logger = Logger.getLogger("");
        Level previousLevel = logger.getLevel();
        Handler[] previousHandlers = logger.getHandlers();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        StreamHandler handler = new StreamHandler(output, new SimpleFormatter());
        handler.setLevel(Level.ALL);
        logger.addHandler(handler);
        try {
            for (Handler previous : previousHandlers) {
                logger.removeHandler(previous);
            }
            logger.setLevel(Level.ALL);
            org.jboss.logging.Logger.getLogger(VerifyEmailCodeRequiredAction.class).trace("capture active");

            TestHarness h = new TestHarness(true, false, "alice@example.test", Map.of());
            h.action.requiredActionChallenge(h.context());
            assertEquals(1, h.sentCodes.size());
            String wrongCode = "482911".equals(h.sentCodes.get(0)) ? "482912" : "482911";
            h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, wrongCode);
            h.action.processAction(h.context());
            assertEquals(VerifyEmailCodeRequiredAction.MSG_INVALID_CODE, h.lastErrorKey);

            h.clock.advanceSeconds(VerifyEmailCodeSettings.DEFAULT_RESEND_COOLDOWN_SECONDS);
            h.formParams.clear();
            h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_RESEND, "true");
            h.action.processAction(h.context());
            assertEquals(2, h.sentCodes.size());

            h.formParams.clear();
            h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, h.sentCodes.get(1));
            h.action.processAction(h.context());
            assertTrue(h.emailVerified);
            assertTrue(h.succeeded);

            handler.flush();
            String logs = output.toString();
            assertTrue(logs.contains("capture active"));
            assertFalse(logs.contains(wrongCode));
            assertFalse(h.sentCodes.stream().anyMatch(logs::contains));
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(previousLevel);
            for (Handler previous : previousHandlers) {
                logger.addHandler(previous);
            }
            handler.close();
        }
    }

    @Test
    void wrongCodeAndMaxAttemptsVoidChallengeAndRefuseRightCodeAfterwards() {
        Map<String, String> config = Map.of(VerifyEmailCodeSettings.MAX_ATTEMPTS, "2");
        TestHarness h = new TestHarness(true, false, "alice@example.test", config);
        h.action.requiredActionChallenge(h.context());
        String rightCode = h.sentCodes.get(0);
        String wrongCode = "000000".equals(rightCode) ? "111111" : "000000";

        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, wrongCode);
        h.action.processAction(h.context());
        assertFalse(h.emailVerified);
        assertFalse(h.succeeded);
        assertEquals(VerifyEmailCodeRequiredAction.MSG_INVALID_CODE, h.lastErrorKey);
        assertLastError(h, VerifyEmailCodeEvents.REASON_INVALID_CODE, rightCode);

        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, wrongCode);
        h.action.processAction(h.context());
        assertFalse(h.emailVerified);
        assertEquals(VerifyEmailCodeRequiredAction.MSG_MAX_ATTEMPTS, h.lastErrorKey);
        assertLastError(h, VerifyEmailCodeEvents.REASON_MAX_ATTEMPTS, rightCode);

        // Even the right code must now be refused.
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, rightCode);
        h.action.processAction(h.context());
        assertFalse(h.emailVerified);
        assertFalse(h.succeeded);
        assertEquals(VerifyEmailCodeRequiredAction.MSG_MAX_ATTEMPTS, h.lastErrorKey);
        assertLastError(h, VerifyEmailCodeEvents.REASON_MAX_ATTEMPTS, rightCode);
    }

    @Test
    void expiredCodeIsRefusedAndNewCodeCanBeRequestedAfterCooldown() {
        Map<String, String> config = Map.of(
                VerifyEmailCodeSettings.CODE_TTL_SECONDS, "120",
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "60");
        TestHarness h = new TestHarness(true, false, "alice@example.test", config);
        h.action.requiredActionChallenge(h.context());
        String firstCode = h.sentCodes.get(0);

        h.clock.advanceSeconds(120);
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, firstCode);
        h.action.processAction(h.context());

        assertFalse(h.emailVerified);
        assertEquals(VerifyEmailCodeRequiredAction.MSG_EXPIRED, h.lastErrorKey);
        assertLastError(h, VerifyEmailCodeEvents.REASON_EXPIRED, firstCode);

        h.formParams.clear();
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_RESEND, "true");
        h.action.processAction(h.context());

        assertEquals(2, h.sentCodes.size());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SENT, h.lastInfoKey);
    }

    @Test
    void enforcesCooldownAndServerWideHourlySendCapAcrossSessions() {
        Map<String, String> config = Map.of(
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "60",
                VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "2");
        TestHarness first = new TestHarness(true, false, "alice@example.test", config);
        first.action.requiredActionChallenge(first.context());
        assertEquals(1, first.sentCodes.size());

        // Resend inside cooldown sends no email.
        first.clock.advanceSeconds(20);
        first.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_RESEND, "true");
        first.action.processAction(first.context());
        assertEquals(1, first.sentCodes.size());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_COOLDOWN, first.lastErrorKey);
        assertEquals(40L, first.lastErrorParams[0]);
        assertLastError(first, VerifyEmailCodeEvents.REASON_COOLDOWN, first.sentCodes.get(0));

        // Past cooldown sends the second code.
        first.clock.advanceSeconds(40);
        first.action.processAction(first.context());
        assertEquals(2, first.sentCodes.size());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SENT, first.lastInfoKey);

        // New authentication session sharing the single-use store hits the hourly cap.
        TestHarness restarted = first.newAuthSession();
        restarted.action.requiredActionChallenge(restarted.context());
        assertEquals(2, restarted.sentCodes.size());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SEND_CAP_REACHED, restarted.lastErrorKey);
        assertEquals(Boolean.FALSE, restarted.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));
        assertLastError(restarted, VerifyEmailCodeEvents.REASON_SEND_CAP_REACHED, restarted.sentCodes.get(0));
    }

    @Test
    void emailChangeRefusesOldCodeAndReissuesInChallengeAndResend() {
        Map<String, String> config = Map.of(
                VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS, "60",
                VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "5");
        TestHarness h = new TestHarness(true, false, "alice@example.test", config);
        h.action.requiredActionChallenge(h.context());
        assertEquals(1, h.sentCodes.size());
        assertEquals("alice@example.test", h.authNotes.get(VerifyEmailCodeRequiredAction.NOTE_CHALLENGE_EMAIL));
        assertEquals(Boolean.TRUE, h.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));
        String oldCode = h.sentCodes.get(0);

        // User changes account email in another session; submitting the old code must fail.
        h.email = "victim@example.test";
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, oldCode);
        h.action.processAction(h.context());
        assertFalse(h.emailVerified);
        assertFalse(h.succeeded);
        assertEquals(VerifyEmailCodeRequiredAction.MSG_EMAIL_CHANGED, h.lastErrorKey);
        assertEquals(Boolean.FALSE, h.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));
        assertTrue(h.authNotes.isEmpty());
        assertLastError(h, VerifyEmailCodeEvents.REASON_EMAIL_CHANGED, oldCode);

        // Re-entering requiredActionChallenge after an email change reissues a code for the new address.
        h.email = "bob@example.test";
        h.action.requiredActionChallenge(h.context());
        assertEquals(2, h.sentCodes.size());
        assertEquals("bob@example.test", h.authNotes.get(VerifyEmailCodeRequiredAction.NOTE_CHALLENGE_EMAIL));
        String bobCode = h.sentCodes.get(1);

        // Email changes again while an active challenge exists; challenge reissues even within cooldown.
        h.email = "carol@example.test";
        h.action.requiredActionChallenge(h.context());
        assertEquals(3, h.sentCodes.size());
        assertEquals("carol@example.test", h.authNotes.get(VerifyEmailCodeRequiredAction.NOTE_CHALLENGE_EMAIL));
        assertEquals(Boolean.TRUE, h.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));

        // Requesting a resend after an email change clears the stale challenge and sends to the new address.
        h.email = "dave@example.test";
        h.formParams.clear();
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_RESEND, "true");
        h.action.processAction(h.context());
        assertEquals(4, h.sentCodes.size());
        assertEquals("dave@example.test", h.authNotes.get(VerifyEmailCodeRequiredAction.NOTE_CHALLENGE_EMAIL));
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SENT, h.lastInfoKey);
        String daveCode = h.sentCodes.get(3);

        h.formParams.clear();
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, daveCode);
        h.action.processAction(h.context());
        assertTrue(h.emailVerified);
        assertTrue(h.succeeded);
        assertTrue(h.authNotes.isEmpty());
        assertFalse(bobCode.isEmpty());
    }

    @Test
    void failedSendReleasesHourlySlot() {
        Map<String, String> config = Map.of(VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR, "1");
        TestHarness h = new TestHarness(true, false, "alice@example.test", config);
        h.failNextSend = true;
        h.action.requiredActionChallenge(h.context());
        assertTrue(h.sentCodes.isEmpty());
        assertTrue(h.authNotes.isEmpty());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SEND_FAILED, h.lastErrorKey);
        assertEquals(Boolean.FALSE, h.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));

        // Retry after mail recovers must succeed because the failed attempt released its slot.
        h.failNextSend = false;
        h.action.requiredActionChallenge(h.context());
        assertEquals(1, h.sentCodes.size());
        assertEquals(Boolean.TRUE, h.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "   ")
    void ignoresAssignedActionWhenEmailIsMissing(String email) {
        TestHarness h = new TestHarness(true, false, email, Map.of());
        h.requiredActions.add(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID);

        h.action.requiredActionChallenge(h.context());

        assertTrue(h.ignored);
        assertFalse(h.succeeded);
        assertFalse(h.emailVerified);
        assertTrue(h.sentCodes.isEmpty());
        assertNull(h.lastTemplate);
        assertTrue(h.events.isEmpty());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "   ")
    void continuesWithoutVerificationWhenEmailIsRemovedBeforeResend(String email) {
        TestHarness h = new TestHarness(true, false, "alice@example.test", Map.of());
        h.action.requiredActionChallenge(h.context());
        assertEquals(1, h.sentCodes.size());
        h.email = email;
        h.lastTemplate = null;
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_RESEND, "true");

        h.action.processAction(h.context());

        assertTrue(h.succeeded);
        assertFalse(h.ignored);
        assertFalse(h.emailVerified);
        assertEquals(1, h.sentCodes.size());
        assertNull(h.lastTemplate);
        assertEquals(1, h.events.size());
    }

    @Test
    void handlesMissingCodeAndSendFailure() {
        TestHarness h = new TestHarness(true, false, "alice@example.test", Map.of());
        h.action.requiredActionChallenge(h.context());
        h.formParams.putSingle(VerifyEmailCodeRequiredAction.PARAM_CODE, "   ");
        h.action.processAction(h.context());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_MISSING_CODE, h.lastErrorKey);
        assertLastError(h, VerifyEmailCodeEvents.REASON_MISSING_CODE, h.sentCodes.get(0));

        TestHarness failingMail = new TestHarness(true, false, "alice@example.test", Map.of());
        failingMail.failNextSend = true;
        failingMail.action.requiredActionChallenge(failingMail.context());
        assertTrue(failingMail.authNotes.isEmpty());
        assertEquals(VerifyEmailCodeRequiredAction.MSG_SEND_FAILED, failingMail.lastErrorKey);
        assertEquals(Boolean.FALSE, failingMail.lastAttributes.get(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE));
        assertLastError(failingMail, VerifyEmailCodeEvents.REASON_SEND_FAILED, null);
    }

    private static void assertLastError(TestHarness h, String expectedReason, String secretCode) {
        assertFalse(h.events.isEmpty());
        Event last = h.events.get(h.events.size() - 1);
        assertEquals(EventType.VERIFY_EMAIL_ERROR, last.getType());
        assertEquals(VerifyEmailCodeRequiredActionFactory.PROVIDER_ID, last.getDetails().get(VerifyEmailCodeEvents.DETAIL_ACTION));
        assertEquals(expectedReason, last.getDetails().get(VerifyEmailCodeEvents.DETAIL_REASON));
        if (secretCode != null) {
            assertFalse(last.getDetails().containsValue(secretCode));
        }
    }

    private static final class TestHarness {
        final boolean verifyEmail;
        String email;
        final Map<String, String> config;
        final MutableClock clock;
        final InMemorySingleUseStore singleUseStore;
        final List<String> sentCodes;
        final List<Event> events;
        final Set<String> requiredActions;
        final Map<String, String> authNotes = new HashMap<>();
        final Map<String, Object> lastAttributes = new HashMap<>();
        final MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        final VerifyEmailCodeRequiredAction action;

        boolean emailVerified;
        boolean succeeded;
        boolean ignored;
        boolean failNextSend;
        String lastTemplate;
        String lastErrorKey;
        Object[] lastErrorParams;
        String lastInfoKey;
        Object[] lastInfoParams;

        TestHarness(boolean verifyEmail, boolean emailVerified, String email, Map<String, String> config) {
            this(
                    verifyEmail,
                    emailVerified,
                    email,
                    config,
                    new MutableClock(1_700_000_000L),
                    null,
                    new ArrayList<>(),
                    new ArrayList<>(),
                    new HashSet<>());
        }

        private TestHarness(
                boolean verifyEmail,
                boolean emailVerified,
                String email,
                Map<String, String> config,
                MutableClock clock,
                InMemorySingleUseStore store,
                List<String> sentCodes,
                List<Event> events,
                Set<String> requiredActions) {
            this.verifyEmail = verifyEmail;
            this.emailVerified = emailVerified;
            this.email = email;
            this.config = config;
            this.clock = clock;
            this.singleUseStore = store == null ? new InMemorySingleUseStore(clock) : store;
            this.sentCodes = sentCodes;
            this.events = events;
            this.requiredActions = requiredActions;
            this.action = new VerifyEmailCodeRequiredAction(clock, new SecureRandom(), (ctx, plainCode, settings) ->
                    VerifyEmailCodeEmail.send(ctx.getSession(), ctx.getRealm(), ctx.getUser(),
                            ctx.getAuthenticationSession(), plainCode, settings));
        }

        TestHarness newAuthSession() {
            return new TestHarness(verifyEmail, emailVerified, email, config, clock, singleUseStore, sentCodes, events, requiredActions);
        }

        RequiredActionContext context() {
            RealmModel realm = proxy(RealmModel.class, (proxy, method, args) -> switch (method.getName()) {
                case "getId" -> "realm-1";
                case "getName" -> "example";
                case "getDisplayName" -> "Example";
                case "isVerifyEmail" -> verifyEmail;
                case "isEventsEnabled" -> true;
                case "getEnabledEventTypesStream" -> Stream.empty();
                case "getEventsListenersStream" -> Stream.empty();
                case "getEventsExpiration" -> 0L;
                default -> defaultValue(method.getReturnType());
            });

            UserModel user = proxy(UserModel.class, (proxy, method, args) -> switch (method.getName()) {
                case "getId" -> "user-1";
                case "getEmail" -> email;
                case "isEmailVerified" -> emailVerified;
                case "setEmailVerified" -> {
                    emailVerified = (boolean) args[0];
                    yield null;
                }
                case "addRequiredAction" -> {
                    requiredActions.add((String) args[0]);
                    yield null;
                }
                case "removeRequiredAction" -> {
                    requiredActions.remove((String) args[0]);
                    yield null;
                }
                case "getRequiredActionsStream" -> requiredActions.stream();
                default -> defaultValue(method.getReturnType());
            });

            EventStoreProvider eventStore = proxy(EventStoreProvider.class, (proxy, method, args) -> {
                if ("onEvent".equals(method.getName()) && args[0] instanceof Event event) {
                    events.add(event);
                    return null;
                }
                return defaultValue(method.getReturnType());
            });

            KeycloakTransactionManager transactionManager = proxy(KeycloakTransactionManager.class,
                    (proxy, method, args) -> defaultValue(method.getReturnType()));
            TracingProvider tracingProvider = new NoopTracingProvider();

            KeycloakSession[] sessionRef = new KeycloakSession[1];
            KeycloakSessionFactory sessionFactory = proxy(KeycloakSessionFactory.class, (proxy, method, args) -> switch (method.getName()) {
                case "getProviderFactoriesStream" -> Stream.empty();
                case "create" -> sessionRef[0];
                default -> defaultValue(method.getReturnType());
            });

            EmailTemplateProvider emailProvider = proxy(EmailTemplateProvider.class, (proxy, method, args) -> switch (method.getName()) {
                case "setRealm", "setUser", "setAuthenticationSession" -> proxy;
                case "send" -> {
                    if (failNextSend) {
                        throw new EmailException("smtp down");
                    }
                    Map<?, ?> attributes = (Map<?, ?>) args[2];
                    sentCodes.add((String) attributes.get(VerifyEmailCodeEmail.ATTR_CODE));
                    yield null;
                }
                default -> defaultValue(method.getReturnType());
            });

            KeycloakSession session = proxy(KeycloakSession.class, (proxy, method, args) -> switch (method.getName()) {
                case "getKeycloakSessionFactory" -> sessionFactory;
                case "getTransactionManager" -> transactionManager;
                case "singleUseObjects" -> singleUseStore;
                case "getProvider" -> {
                    if (args[0] == EmailTemplateProvider.class) {
                        yield emailProvider;
                    }
                    if (args[0] == EventStoreProvider.class) {
                        yield eventStore;
                    }
                    if (args[0] == TracingProvider.class) {
                        yield tracingProvider;
                    }
                    yield null;
                }
                case "getAllProviders" -> Set.of();
                default -> defaultValue(method.getReturnType());
            });
            sessionRef[0] = session;

            AuthenticationSessionModel authSession = proxy(AuthenticationSessionModel.class, (proxy, method, args) -> switch (method.getName()) {
                case "getAuthNote" -> authNotes.get((String) args[0]);
                case "setAuthNote" -> {
                    authNotes.put((String) args[0], (String) args[1]);
                    yield null;
                }
                case "removeAuthNote" -> {
                    authNotes.remove((String) args[0]);
                    yield null;
                }
                default -> defaultValue(method.getReturnType());
            });

            HttpRequest request = proxy(HttpRequest.class, (proxy, method, args) -> {
                if ("getDecodedFormParameters".equals(method.getName())) {
                    return formParams;
                }
                return defaultValue(method.getReturnType());
            });

            LoginFormsProvider form = proxy(LoginFormsProvider.class, (proxy, method, args) -> switch (method.getName()) {
                case "setAttribute" -> {
                    lastAttributes.put((String) args[0], args[1]);
                    yield proxy;
                }
                case "setError" -> {
                    lastErrorKey = (String) args[0];
                    lastErrorParams = args.length > 1 ? (Object[]) args[1] : new Object[0];
                    yield proxy;
                }
                case "setInfo" -> {
                    lastInfoKey = (String) args[0];
                    lastInfoParams = args.length > 1 ? (Object[]) args[1] : new Object[0];
                    yield proxy;
                }
                case "createForm" -> {
                    lastTemplate = (String) args[0];
                    yield null;
                }
                default -> defaultValue(method.getReturnType());
            });

            RequiredActionConfigModel configModel = new RequiredActionConfigModel();
            configModel.setConfig(new HashMap<>(config));

            EventBuilder eventBuilder = new EventBuilder(realm, session);
            assertNotNull(eventBuilder);

            return proxy(RequiredActionContext.class, (proxy, method, args) -> switch (method.getName()) {
                case "getRealm" -> realm;
                case "getUser" -> user;
                case "getSession" -> session;
                case "getAuthenticationSession" -> authSession;
                case "getHttpRequest" -> request;
                case "getEvent" -> eventBuilder;
                case "getConfig" -> configModel;
                case "form" -> form;
                case "challenge" -> null;
                case "ignore" -> {
                    ignored = true;
                    yield null;
                }
                case "success" -> {
                    succeeded = true;
                    yield null;
                }
                default -> defaultValue(method.getReturnType());
            });
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }

    private static Object defaultValue(Class<?> returnType) {
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == int.class) {
            return 0;
        }
        if (returnType == long.class) {
            return 0L;
        }
        return null;
    }

    private static final class InMemorySingleUseStore implements SingleUseObjectProvider {
        private record Entry(Map<String, String> notes, long expiresAtEpochSeconds) {
        }

        private final ConcurrentHashMap<String, Entry> entries = new ConcurrentHashMap<>();
        private final Clock clock;

        InMemorySingleUseStore(Clock clock) {
            this.clock = clock;
        }

        private long now() {
            return clock.millis() / 1000L;
        }

        private boolean isExpired(Entry entry) {
            return entry.expiresAtEpochSeconds() <= now();
        }

        @Override
        public void put(String key, long lifespanSeconds, Map<String, String> notes) {
            entries.put(key, new Entry(new HashMap<>(notes), now() + lifespanSeconds));
        }

        @Override
        public Map<String, String> get(String key) {
            Entry found = entries.get(key);
            if (found == null) {
                return null;
            }
            if (isExpired(found)) {
                entries.remove(key, found);
                return null;
            }
            return new HashMap<>(found.notes());
        }

        @Override
        public Map<String, String> remove(String key) {
            Entry removed = entries.remove(key);
            if (removed == null || isExpired(removed)) {
                return null;
            }
            return removed.notes();
        }

        @Override
        public boolean replace(String key, Map<String, String> notes) {
            boolean[] replaced = {false};
            entries.computeIfPresent(key, (k, existing) -> {
                if (isExpired(existing)) {
                    return null;
                }
                replaced[0] = true;
                return new Entry(new HashMap<>(notes), Long.MAX_VALUE);
            });
            return replaced[0];
        }

        @Override
        public boolean putIfAbsent(String key, long lifespanInSeconds) {
            boolean[] inserted = {false};
            entries.compute(key, (k, existing) -> {
                if (existing == null || isExpired(existing)) {
                    inserted[0] = true;
                    return new Entry(new HashMap<>(), now() + lifespanInSeconds);
                }
                return existing;
            });
            return inserted[0];
        }

        @Override
        public boolean contains(String key) {
            return get(key) != null;
        }

        @Override
        public void close() {
        }
    }

    private static final class MutableClock extends Clock {
        private long epochSeconds;

        MutableClock(long epochSeconds) {
            this.epochSeconds = epochSeconds;
        }

        void advanceSeconds(long seconds) {
            this.epochSeconds += seconds;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochSecond(epochSeconds);
        }
    }
}
