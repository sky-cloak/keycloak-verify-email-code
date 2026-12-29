package io.skycloak.keycloak.verifyemailcode;

import freemarker.template.TemplateNumberModel;

/**
 * A number for templates to pass to {@code msg()}, where a plural-aware message can choose on it.
 * Some supported Keycloak versions hand a plain template number to {@code MessageFormat} still wrapped
 * by FreeMarker, which a {@code choice} format rejects. This value is a {@link Number} itself.
 */
final class MessageNumber extends Number implements TemplateNumberModel {

    private static final long serialVersionUID = 1L;

    private final int value;

    MessageNumber(int value) {
        this.value = value;
    }

    @Override
    public Number getAsNumber() {
        return value;
    }

    @Override
    public int intValue() {
        return value;
    }

    @Override
    public long longValue() {
        return value;
    }

    @Override
    public float floatValue() {
        return value;
    }

    @Override
    public double doubleValue() {
        return value;
    }
}
