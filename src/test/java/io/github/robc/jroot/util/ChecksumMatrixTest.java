package io.github.robc.jroot.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.robc.jroot.transfer.Checksum;

/**
 * The running sums, against the values other people have published for them.
 *
 * <p>A checksum is the one number in a transfer that nobody can eyeball, so
 * it is worth pinning to known answers: the empty string, {@code "abc"}, and
 * the same input fed a byte at a time — which is how a fetch feeds it.
 */
class ChecksumMatrixTest {

    private static final byte[] ABC = "abc".getBytes(StandardCharsets.US_ASCII);

    @ParameterizedTest
    @CsvSource({
            "adler32,024d0127",
            "crc32,352441c2",
            "crc32c,364b3fb7",
            "md5,900150983cd24fb0d6963f7d28e17f72",
            "sha1,a9993e364706816aba3e25717850c26c9cd0d89d",
            "sha256,ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
    void theSumOfAbcIsWhatEveryoneElseSaysItIs(String algorithm, String expected)
            throws java.io.IOException {
        assertEquals(expected, Checksum.of(algorithm, new ByteArrayInputStream(ABC)));
    }

    @ParameterizedTest
    @CsvSource({
            "adler32,00000001",
            "crc32,00000000",
            "crc32c,00000000",
            "md5,d41d8cd98f00b204e9800998ecf8427e",
            "sha256,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
    void theSumOfNothingIsTheEmptyValue(String algorithm, String expected)
            throws java.io.IOException {
        assertEquals(expected, Checksum.of(algorithm, new ByteArrayInputStream(new byte[0])));
    }

    @ParameterizedTest
    @ValueSource(strings = {"adler32", "crc32", "crc32c", "md5", "sha1", "sha256", "sha512"})
    void feedingItAByteAtATimeGivesTheSameSumAsFeedingItOnce(String algorithm) {
        Checksum whole = Checksum.of(algorithm);
        whole.update(ABC);
        Checksum piecemeal = Checksum.of(algorithm);
        for (byte b : ABC) {
            piecemeal.update(new byte[] {b});
        }
        assertEquals(whole.value(), piecemeal.value(), algorithm + ": a fetch feeds it in whatever sizes arrive");
    }

    @ParameterizedTest
    @ValueSource(strings = {"adler32", "crc32", "crc32c", "md5", "sha1", "sha256", "sha512"})
    void everyAlgorithmThisOffersCanBeComputedHere(String algorithm) {
        assertTrue(Checksum.ALGORITHMS.contains(algorithm), algorithm);
        assertTrue(Checksum.supports(algorithm), algorithm);
        assertFalse(Checksum.of(algorithm).value().isEmpty());
    }

    @Test
    void anAlgorithmNobodyHasIsRefusedRatherThanGuessed() {
        assertFalse(Checksum.supports("crc64"));
        org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                () -> Checksum.of("crc64"));
    }

    @ParameterizedTest
    @CsvSource({
            "adler32,024d0127,024d0127,true",
            "adler32,024d0127,24d0127,true",
            "adler32,024d0127,024D0127,true",
            "adler32,024d0127,024d0128,false",
            "sha256,ABC,abc,true",
            "sha256,abc,abd,false"})
    void valuesAreComparedLenientlyAboutPaddingAndCaseButNotAboutTheSum(
            String algorithm, String left, String right, boolean same) {
        assertEquals(same, Checksum.same(left, right), left + " vs " + right);
    }

    @Test
    void theDefaultAlgorithmIsTheOneWlcgStorageCarries() {
        assertEquals("adler32", Checksum.DEFAULT);
        assertEquals(Checksum.DEFAULT, Checksum.ALGORITHMS.get(0), "and it is asked for first");
    }
}
