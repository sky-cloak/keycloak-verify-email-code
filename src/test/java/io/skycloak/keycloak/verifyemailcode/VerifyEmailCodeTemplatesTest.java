package io.skycloak.keycloak.verifyemailcode;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;

import freemarker.cache.ClassTemplateLoader;
import freemarker.cache.MultiTemplateLoader;
import freemarker.cache.StringTemplateLoader;
import freemarker.cache.TemplateLoader;
import freemarker.core.HTMLOutputFormat;
import freemarker.template.Configuration;
import freemarker.template.TemplateException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.theme.beans.MessageFormatterMethod;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Renders the shipped templates and message bundles the way Keycloak does. */
final class VerifyEmailCodeTemplatesTest {

    private static final String PAGE = VerifyEmailCodeRequiredAction.LOGIN_TEMPLATE;
    private static final String HTML_EMAIL = "html/" + VerifyEmailCodeEmail.TEMPLATE;
    private static final String TEXT_EMAIL = "text/" + VerifyEmailCodeEmail.TEMPLATE;

    @ParameterizedTest
    @CsvSource({
        "en, 1, The code expires in 1 minute.",
        "en, 10, The code expires in 10 minutes.",
        "fr, 1, Le code expire dans 1 minute.",
        "fr, 10, Le code expire dans 10 minutes."
    })
    void codePageShowsExpiryWithMatchingPlural(String language, int minutes, String expected) throws Exception {
        String page = render(PAGE, language, pageModel(true, minutes));

        assertTrue(page.contains(expected), page);
    }

    @ParameterizedTest
    @CsvSource({
        "en, 1, This code expires in 1 minute and",
        "en, 10, This code expires in 10 minutes and",
        "fr, 1, Ce code expire dans 1 minute et",
        "fr, 10, Ce code expire dans 10 minutes et"
    })
    void bothEmailsShowExpiryWithMatchingPlural(String language, int minutes, String expected) throws Exception {
        for (String template : new String[] {HTML_EMAIL, TEXT_EMAIL}) {
            String email = render(template, language, emailModel("Example", minutes));

            assertTrue(email.contains(expected), email);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"en", "fr"})
    void codePageShowsSentToAndExpiryLinesOnlyWhileCodeIsActive(String language) throws Exception {
        Properties messages = messages(language);
        String sentTo = messages.getProperty("verifyEmailCodeInstruction").replace("{0}", "alice@example.test");

        String active = render(PAGE, language, pageModel(true, 10));
        assertTrue(active.contains(sentTo), active);
        assertEquals(2, occurrences(active, "class=\"instruction\""), active);

        String inactive = render(PAGE, language, pageModel(false, 10));
        assertFalse(inactive.contains("alice@example.test"), inactive);
        assertEquals(0, occurrences(inactive, "class=\"instruction\""), inactive);
        assertTrue(inactive.contains("name=\"resend\""), inactive);
    }

    @ParameterizedTest
    @ValueSource(strings = {"en", "fr"})
    void realmNameIsLiteralInTextEmailAndEscapedInHtmlEmail(String language) throws Exception {
        Map<String, Object> model = emailModel("Tom's R&D", 10);

        String text = render(TEXT_EMAIL, language, model);
        assertTrue(text.contains("Tom's R&D"), text);
        assertFalse(text.contains("&#39;"), text);
        assertFalse(text.contains("&amp;"), text);

        String html = render(HTML_EMAIL, language, model);
        assertTrue(html.contains("Tom&#39;s R&amp;D"), html);
        assertFalse(html.contains("Tom's R&D"), html);
    }

    private static Map<String, Object> pageModel(boolean codeActive, int minutes) {
        Map<String, Object> model = new HashMap<>();
        model.put(VerifyEmailCodeRequiredAction.ATTR_EMAIL, "alice@example.test");
        model.put(VerifyEmailCodeRequiredAction.ATTR_CODE_LENGTH, 6);
        model.put(VerifyEmailCodeRequiredAction.ATTR_EXPIRATION_MINUTES, VerifyEmailCodeEmail.expirationMinutes(minutes * 60));
        model.put(VerifyEmailCodeRequiredAction.ATTR_CODE_ACTIVE, codeActive);
        model.put("properties", Map.of());
        model.put("url", Map.of("loginAction", "/login-action"));
        return model;
    }

    private static Map<String, Object> emailModel(String realmName, int minutes) {
        Map<String, Object> model = new HashMap<>();
        model.put(VerifyEmailCodeEmail.ATTR_CODE, "123456");
        model.put(VerifyEmailCodeEmail.ATTR_REALM_NAME, realmName);
        model.put(VerifyEmailCodeEmail.ATTR_EXPIRATION_MINUTES, VerifyEmailCodeEmail.expirationMinutes(minutes * 60));
        return model;
    }

    private static String render(String template, String language, Map<String, Object> model)
            throws IOException, TemplateException {
        // Keycloak's layout is not on the test classpath, so a minimal one stands in for it.
        StringTemplateLoader layout = new StringTemplateLoader();
        layout.putTemplate("template.ftl",
                "<#macro registrationLayout displayMessage=true><#nested \"header\"><#nested \"form\"></#macro>");

        Configuration configuration = new Configuration(Configuration.VERSION_2_3_32);
        configuration.setDefaultEncoding("UTF-8");
        configuration.setOutputFormat(HTMLOutputFormat.INSTANCE);
        configuration.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[] {
            new ClassTemplateLoader(VerifyEmailCodeTemplatesTest.class, "/theme-resources/templates"),
            layout
        }));

        Map<String, Object> data = new HashMap<>(model);
        data.put("msg", new MessageFormatterMethod(Locale.forLanguageTag(language), messages(language)));

        StringWriter out = new StringWriter();
        configuration.getTemplate(template).process(data, out);
        return out.toString();
    }

    private static Properties messages(String language) throws IOException {
        String path = "/theme-resources/messages/messages_" + language + ".properties";
        Properties messages = new Properties();
        try (InputStream in = VerifyEmailCodeTemplatesTest.class.getResourceAsStream(path)) {
            messages.load(in);
        }
        return messages;
    }

    private static int occurrences(String text, String part) {
        return text.split(Pattern.quote(part), -1).length - 1;
    }
}
