package io.github.robc.jroot.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.robc.jroot.crypto.Certs;

/**
 * The rules for "is this certificate one for the host I dialled", which GSI's
 * certificate exchange does not answer for itself.
 *
 * <p>The certificates are real ones, minted by the same helper the GSI tests
 * use, so the subject and its encoding are the ones a server would send.
 */
class ServerNamesTest {

    @Test
    void anExactNameMatchesWhateverTheCase() {
        assertTrue(ServerNames.matchesName("eos.example.org", "eos.example.org"));
        assertTrue(ServerNames.matchesName("EOS.Example.ORG", "eos.example.org"));
        assertTrue(ServerNames.matchesName("eos.example.org.", "eos.Example.org"));
        assertFalse(ServerNames.matchesName("eos.example.org", "eos2.example.org"));
        assertFalse(ServerNames.matchesName("eos.example.org", "sub.eos.example.org"));
    }

    @Test
    void aWildcardCoversExactlyOneLabel() {
        assertTrue(ServerNames.matchesName("*.example.org", "eos.example.org"));
        assertTrue(ServerNames.matchesName("*.example.org", "EOS.example.org"));
        assertFalse(ServerNames.matchesName("*.example.org", "a.b.example.org"));
        assertFalse(ServerNames.matchesName("*.example.org", "example.org"),
                "a wildcard is not the domain itself");
        assertFalse(ServerNames.matchesName("*.*.example.org", "a.b.example.org"),
                "one label, not a pattern language");
    }

    @Test
    void anIpLiteralIsRecognisedForWhatItIs() {
        assertTrue(ServerNames.isIpLiteral("192.168.0.1"));
        assertTrue(ServerNames.isIpLiteral("[2001:db8::1]"));
        assertTrue(ServerNames.isIpLiteral("2001:db8::1"));
        assertFalse(ServerNames.isIpLiteral("eos.example.org"));
        assertFalse(ServerNames.isIpLiteral("192.168.0"));
        assertFalse(ServerNames.isIpLiteral("192.168.0.x"));
    }

    @Test
    void aCertificateIsMatchedByTheNameInItAndByNoOther() {
        X509Certificate certificate = certificate("eos-door.cern.ch");

        assertTrue(ServerNames.matches(certificate, List.of("eos-door.cern.ch")));
        assertTrue(ServerNames.matches(certificate, List.of("elsewhere.example.org",
                "EOS-DOOR.CERN.CH")), "any one of the names asked for is enough");
        assertFalse(ServerNames.matches(certificate, List.of("eos.example.org")));
        assertFalse(ServerNames.matches(certificate, List.of()),
                "an empty list is not 'any host at all'");
        assertFalse(ServerNames.matches(null, List.of("eos-door.cern.ch")));
    }

    @Test
    void aWildcardNameInACertificateCoversOneLabelBelowIt() {
        X509Certificate certificate = certificate("*.cern.ch");

        assertTrue(ServerNames.matches(certificate, List.of("eos.cern.ch")));
        assertFalse(ServerNames.matches(certificate, List.of("a.eos.cern.ch")));
    }

    @Test
    void theCommonNameIsReadOutOfTheSubject() {
        assertEquals("eos-door.cern.ch", ServerNames.commonName(certificate("eos-door.cern.ch")));
        assertEquals("eos-door.cern.ch",
                ServerNames.commonNameOf("CN=eos-door.cern.ch,O=Example,C=CH"),
                "a name is not read out of the whole subject line");
        assertEquals("a,b.example.org",
                ServerNames.commonNameOf("CN=a\\,b.example.org,O=Example"),
                "an escaped comma is part of the name, not the end of it");
    }

    private static X509Certificate certificate(String commonName) {
        KeyPair caKeys = Certs.keyPair();
        X509Certificate ca = Certs.ca(caKeys, "JRoot Test CA", Duration.ofDays(1));
        return Certs.issued(ca, caKeys.getPrivate(), Certs.keyPair(), commonName, Duration.ofDays(1));
    }
}
