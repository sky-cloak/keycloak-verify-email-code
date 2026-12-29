package io.skycloak.keycloak.verifyemailcode;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.ServiceLoader;
import java.util.function.Function;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class VerifyEmailCodeRequiredActionFactoryTest {

    @Test
    void registersExpectedIdAndDisplayText() {
        VerifyEmailCodeRequiredActionFactory factory = new VerifyEmailCodeRequiredActionFactory();
        assertEquals("skycloak-verify-email-code", factory.getId());
        assertEquals("Verify Email by Code (Skycloak)", factory.getDisplayText());
        assertInstanceOf(VerifyEmailCodeRequiredAction.class, factory.create(null));
    }

    @Test
    void isDiscoverableViaServiceLoader() {
        ServiceLoader<RequiredActionFactory> loader = ServiceLoader.load(RequiredActionFactory.class);
        List<RequiredActionFactory> matches = StreamSupport.stream(loader.spliterator(), false)
                .filter(f -> VerifyEmailCodeRequiredActionFactory.PROVIDER_ID.equals(f.getId()))
                .toList();
        assertEquals(1, matches.size());
        assertInstanceOf(VerifyEmailCodeRequiredActionFactory.class, matches.get(0));
    }

    @Test
    void logsNameAndVersionOnceAtStartup() {
        List<String> lines = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord entry) {
                lines.add(entry.getLevel() + " " + entry.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger(VerifyEmailCodeRequiredActionFactory.class.getName());
        logger.addHandler(handler);
        try {
            new VerifyEmailCodeRequiredActionFactory().init(null);
        } finally {
            logger.removeHandler(handler);
        }

        String version = System.getProperty("project.version");
        assertEquals(List.of("INFO keycloak-verify-email-code " + version + " initialized"), lines);
    }

    @Test
    void exposesAllSettingsWithDefaultsInMetadata() {
        VerifyEmailCodeRequiredActionFactory factory = new VerifyEmailCodeRequiredActionFactory();
        Map<String, ProviderConfigProperty> props = factory.getConfigMetadata().stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity()));

        assertEquals(5, props.size());
        assertEquals("6", props.get(VerifyEmailCodeSettings.CODE_LENGTH).getDefaultValue());
        assertEquals("600", props.get(VerifyEmailCodeSettings.CODE_TTL_SECONDS).getDefaultValue());
        assertEquals("5", props.get(VerifyEmailCodeSettings.MAX_ATTEMPTS).getDefaultValue());
        assertEquals("60", props.get(VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS).getDefaultValue());
        assertEquals("5", props.get(VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR).getDefaultValue());
    }

    @Test
    void helpTextsSayThatZeroDisablesTheSendLimits() {
        Map<String, ProviderConfigProperty> props = new VerifyEmailCodeRequiredActionFactory().getConfigMetadata()
                .stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity()));

        String cooldown = props.get(VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS).getHelpText();
        String sendCap = props.get(VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR).getHelpText();
        assertTrue(cooldown.contains("(0 disables the cooldown)"), cooldown);
        assertTrue(sendCap.contains("(0 disables the cap)"), sendCap);
    }

    @Test
    void bundlesLoginAndEmailTemplatesAndMatchingEnglishAndFrenchMessages() throws IOException {
        assertResourceExists("theme-resources/templates/" + VerifyEmailCodeRequiredAction.LOGIN_TEMPLATE);
        assertResourceExists("theme-resources/templates/html/" + VerifyEmailCodeEmail.TEMPLATE);
        assertResourceExists("theme-resources/templates/text/" + VerifyEmailCodeEmail.TEMPLATE);

        Properties en = loadProperties("theme-resources/messages/messages_en.properties");
        Properties fr = loadProperties("theme-resources/messages/messages_fr.properties");

        assertEquals(en.stringPropertyNames(), fr.stringPropertyNames());
        for (String key : en.stringPropertyNames()) {
            assertTrue(!en.getProperty(key).isBlank(), "blank EN value for " + key);
            assertTrue(!fr.getProperty(key).isBlank(), "blank FR value for " + key);
        }
    }

    private static void assertResourceExists(String path) throws IOException {
        try (InputStream in = VerifyEmailCodeRequiredActionFactoryTest.class.getClassLoader().getResourceAsStream(path)) {
            assertNotNull(in, "Missing resource: " + path);
        }
    }

    private static Properties loadProperties(String path) throws IOException {
        Properties props = new Properties();
        try (InputStream in = VerifyEmailCodeRequiredActionFactoryTest.class.getClassLoader().getResourceAsStream(path)) {
            assertNotNull(in, "Missing resource: " + path);
            props.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        }
        return props;
    }
}
