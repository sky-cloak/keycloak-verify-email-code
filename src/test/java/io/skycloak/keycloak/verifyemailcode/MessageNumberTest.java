package io.skycloak.keycloak.verifyemailcode;

import java.text.MessageFormat;
import java.util.Locale;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class MessageNumberTest {

    @ParameterizedTest
    @CsvSource({
        "1, 1 minute",
        "2, 2 minutes"
    })
    void choiceMessagePicksSingularOrPlural(int value, String expected) {
        MessageFormat format = new MessageFormat("{0,choice,1#1 minute|1<{0} minutes}", Locale.ENGLISH);

        assertEquals(expected, format.format(new Object[] {new MessageNumber(value)}));
    }

    @ParameterizedTest
    @ValueSource(ints = {Integer.MIN_VALUE, -1, 0, 1, 2, 10, Integer.MAX_VALUE})
    void everyNumberViewMatchesTheValue(int value) {
        MessageNumber number = new MessageNumber(value);

        assertEquals(value, number.intValue());
        assertEquals((long) value, number.longValue());
        assertEquals((float) value, number.floatValue());
        assertEquals((double) value, number.doubleValue());
    }

    @Test
    void templateNumberMatchesTheValue() {
        assertEquals(Integer.valueOf(10), new MessageNumber(10).getAsNumber());
    }
}
