package io.skycloak.keycloak.verifyemailcode;

import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * Registers the {@code skycloak-verify-email-code} required action and exposes its
 * per-realm configuration metadata in the Keycloak admin console.
 */
public class VerifyEmailCodeRequiredActionFactory implements RequiredActionFactory {

    public static final String PROVIDER_ID = "skycloak-verify-email-code";
    public static final String DISPLAY_TEXT = "Verify Email by Code (Skycloak)";

    private static final Logger LOG = Logger.getLogger(VerifyEmailCodeRequiredActionFactory.class);

    private static final VerifyEmailCodeRequiredAction SINGLETON = new VerifyEmailCodeRequiredAction();

    private static final List<ProviderConfigProperty> CONFIG_METADATA = ProviderConfigurationBuilder.create()
            .property()
            .name(VerifyEmailCodeSettings.CODE_LENGTH)
            .label("Code length")
            .helpText("Number of digits in each verification code (4 to 10).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Integer.toString(VerifyEmailCodeSettings.DEFAULT_CODE_LENGTH))
            .add()
            .property()
            .name(VerifyEmailCodeSettings.CODE_TTL_SECONDS)
            .label("Code lifetime (seconds)")
            .helpText("How long each verification code stays valid before it expires.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Integer.toString(VerifyEmailCodeSettings.DEFAULT_CODE_TTL_SECONDS))
            .add()
            .property()
            .name(VerifyEmailCodeSettings.MAX_ATTEMPTS)
            .label("Maximum wrong attempts")
            .helpText("Maximum number of wrong tries allowed before a code is voided.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Integer.toString(VerifyEmailCodeSettings.DEFAULT_MAX_ATTEMPTS))
            .add()
            .property()
            .name(VerifyEmailCodeSettings.RESEND_COOLDOWN_SECONDS)
            .label("Resend cooldown (seconds)")
            .helpText("Minimum wait between sending verification codes in the same sign-in session (0 disables the cooldown).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Integer.toString(VerifyEmailCodeSettings.DEFAULT_RESEND_COOLDOWN_SECONDS))
            .add()
            .property()
            .name(VerifyEmailCodeSettings.MAX_SENDS_PER_HOUR)
            .label("Maximum sends per hour")
            .helpText("Maximum number of codes sent to a user per hour across all sign-in sessions (0 disables the cap).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Integer.toString(VerifyEmailCodeSettings.DEFAULT_MAX_SENDS_PER_HOUR))
            .add()
            .build();

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayText() {
        return DISPLAY_TEXT;
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return CONFIG_METADATA;
    }

    @Override
    public void init(Config.Scope config) {
        LOG.infof("%s %s initialized", Version.NAME, Version.VERSION);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
