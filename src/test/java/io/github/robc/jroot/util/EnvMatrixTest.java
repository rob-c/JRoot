package io.github.robc.jroot.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The {@code XRD_*} advice, parsed. The rule the reference client follows, and
 * this one with it: a value that is unset, unparseable or out of range leaves
 * the caller's default alone, because a job should not die of a typo in
 * somebody's profile.
 */
class EnvMatrixTest {

    @ParameterizedTest
    @CsvSource({
            "1,1,16,1", "4,1,16,4", "16,1,16,16", " 4 ,1,16,4",
            "0,1,16,-1", "17,1,16,-1", "-1,1,16,-1", "four,1,16,-1", ",1,16,-1",
            "99999999999999,1,16,-1", "4.0,1,16,-1", "0x10,1,16,-1"})
    void aCountIsKeptOnlyWhenItIsOneAndInsideItsRange(
            String value, int least, int most, int expected) {
        assertEquals(expected, Env.parse(value == null ? "" : value, least, most), "'" + value + "'");
    }

    @ParameterizedTest
    @CsvSource({"0,0,0,0", "-5,-5,5,-5", "5,-5,5,5", "6,-5,5,-1"})
    void aRangeThatStraddlesZeroIsHonoured(String value, int least, int most, int expected) {
        assertEquals(expected, Env.parse(value, least, most));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1", "true", "TRUE", "True", "yes", "YES", "yEs"})
    void everyWayOfSayingYesIsYes(String value) {
        assertTrue(Env.flagOf(value), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "false", "no", "off", "", "maybe", "2", " true-ish"})
    void anythingElseIsNo(String value) {
        assertFalse(Env.flagOf(value), value);
    }

    @Test
    void aVariableNobodySetSaysNothing() {
        assertEquals("", Env.text("JROOT_ENV_MATRIX_NOTHING"));
        assertEquals(Env.UNSET, Env.number("JROOT_ENV_MATRIX_NOTHING", 1, 2));
        assertNull(Env.seconds("JROOT_ENV_MATRIX_NOTHING"),
                "null rather than zero, because zero seconds is a real setting");
        assertFalse(Env.flag("JROOT_ENV_MATRIX_NOTHING"));
    }

    @Test
    void secondsAreBoundedByWhatADurationCanMeanthere() {
        // Env.seconds reads 1..86400, so a day is the longest a variable can ask for.
        assertNull(Env.seconds("JROOT_ENV_MATRIX_NOTHING"));
        assertEquals(86400, Env.parse("86400", 1, 86400));
        assertEquals(Env.UNSET, Env.parse("86401", 1, 86400));
    }
}
