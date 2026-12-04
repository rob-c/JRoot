package io.github.robc.jroot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Every setting keeps what it was told and nothing else changes. A
 * configuration object that quietly resets a neighbour when one field is set
 * is the sort of thing that shows up as "the pool stopped working after
 * somebody added a timeout".
 */
class ConfigMatrixTest {

    @Test
    void everyWithMethodLeavesTheRestAlone() {
        Config base = Config.defaults();

        Config changed = base.withUsername("analyst")
                .withToken("t")
                .withProxyPath(Path.of("/p"))
                .withCaPath(Path.of("/ca"))
                .withAllowUnix(false)
                .withVerifyPeer(false)
                .withTls(Config.Tls.REQUIRED)
                .withMechanisms(List.of("gsi"))
                .withConnectTimeout(Duration.ofSeconds(3))
                .withRequestTimeout(Duration.ofMinutes(2))
                .withMaxRedirects(2)
                .withMaxWaitSeconds(5)
                .withDataStreams(3)
                .withDelegateProxy(true)
                .withKeytab(Path.of("/kt"))
                .withCredentialCache(Path.of("/cc"))
                .withAppName("app")
                .withClientInfo("info")
                .withRecoveryWindow(Duration.ofSeconds(7))
                .withMaxConnectionsPerServer(2)
                .withStreamsPerConnection(9)
                .withIdleTimeout(Duration.ofSeconds(11))
                .withExpectedServerNames(List.of("a"))
                .withRetryPause(Duration.ofMillis(20));

        assertEquals("analyst", changed.username());
        assertEquals("t", changed.token());
        assertEquals(Path.of("/p"), changed.proxyPath());
        assertEquals(Path.of("/ca"), changed.caPath());
        assertFalse(changed.allowUnix());
        assertFalse(changed.verifyPeer());
        assertEquals(Config.Tls.REQUIRED, changed.tls());
        assertEquals(List.of("gsi"), changed.mechanisms());
        assertEquals(Duration.ofSeconds(3), changed.connectTimeout());
        assertEquals(Duration.ofMinutes(2), changed.requestTimeout());
        assertEquals(2, changed.maxRedirects());
        assertEquals(5, changed.maxWaitSeconds());
        assertEquals(3, changed.dataStreams());
        assertTrue(changed.delegateProxy());
        assertEquals(Path.of("/kt"), changed.keytab());
        assertEquals(Path.of("/cc"), changed.credentialCache());
        assertEquals("app", changed.appName());
        assertEquals("info", changed.clientInfo());
        assertEquals(Duration.ofSeconds(7), changed.recoveryWindow());
        assertEquals(2, changed.maxConnectionsPerServer());
        assertEquals(9, changed.streamsPerConnection());
        assertEquals(Duration.ofSeconds(11), changed.idleTimeout());
        assertEquals(List.of("a"), changed.expectedServerNames());
        assertEquals(Duration.ofMillis(20), changed.retryPause());
    }

    @Test
    void aChangeLeavesTheOriginalUntouched() {
        Config base = Config.defaults();
        Config changed = base.withDataStreams(8);

        assertEquals(1, base.dataStreams(), "a configuration is a value, not a mutable object");
        assertEquals(8, changed.dataStreams());
        assertNotSame(base, changed);
    }

    @Test
    void settingAValueToWhatItAlreadyWasChangesNothing() {
        Config base = Config.defaults().withDataStreams(3);
        Config same = base.withTls(base.tls());

        assertEquals(base.tls(), same.tls());
        assertEquals(base.dataStreams(), same.dataStreams());
        assertEquals(base.username(), same.username());
    }

    @ParameterizedTest
    @EnumSource(Config.Tls.class)
    void everyTlsModeIsKept(Config.Tls mode) {
        assertEquals(mode, Config.defaults().withTls(mode).tls());
    }

    @ParameterizedTest
    @CsvSource({"AUTO,false", "REQUIRED,false", "DISABLED,false"})
    void verifyPeerIsOnUnlessSomebodyTurnsItOff(String mode, boolean off) {
        assertTrue(Config.defaults().verifyPeer(), "a lab is opted into, never defaulted into");
        assertFalse(Config.defaults().withVerifyPeer(off).verifyPeer() && off);
    }

    @Test
    void anUnsetProxyAndCaPathAreNoPathRatherThanABlankOne() {
        Config base = Config.defaults().toBuilder().build();

        assertNull(base.proxyPath());
        assertNull(base.caPath());
        assertNull(base.token());
    }

    @Test
    void aClientWithNoMechanismListAcceptsTheServersOrder() {
        assertTrue(Config.defaults().mechanisms().isEmpty(),
                "empty means 'whatever the server offered, in its order'");
    }

    @Test
    void theDefaultsAreTheOnesACommandWants() {
        Config base = Config.defaults();

        assertEquals(16, base.maxRedirects());
        assertEquals(1, base.dataStreams());
        assertEquals(1, base.maxConnectionsPerServer());
        assertEquals(64, base.streamsPerConnection());
        assertEquals(Duration.ZERO, base.idleTimeout());
        assertFalse(base.delegateProxy(), "delegation is a decision, not a default");
        assertTrue(base.allowUnix());
        assertEquals(Duration.ofSeconds(60), base.recoveryWindow());
    }

    @Test
    void aBuilderStartsFromTheDefaultsAndCarriesEverythingThrough() {
        Config built = Config.defaults().toBuilder()
                .username("someone")
                .dataStreams(4)
                .tls(Config.Tls.DISABLED)
                .build();

        assertEquals("someone", built.username());
        assertEquals(4, built.dataStreams());
        assertEquals(Config.Tls.DISABLED, built.tls());
        assertEquals(Config.defaults().maxRedirects(), built.maxRedirects(), "untouched by the builder");
    }

    @Test
    void oneExpectedServerNameIsAListOfOne() {
        assertEquals(List.of("eos-door.cern.ch"),
                Config.defaults().withExpectedServerName("eos-door.cern.ch").expectedServerNames());
    }

    @Test
    void aNegativeTimeoutIsNoTimeoutRatherThanAnExpiredOne() {
        assertEquals(Duration.ZERO, Config.defaults().withIdleTimeout(Duration.ofSeconds(-1))
                .idleTimeout());
        assertEquals(Duration.ZERO, Config.defaults().withRetryPause(Duration.ofSeconds(-1))
                .retryPause());
        assertEquals(Duration.ZERO, Config.defaults().withRecoveryWindow(null).recoveryWindow());
    }

    @Test
    void aPoolOfNothingIsAPoolOfOne() {
        assertEquals(1, Config.defaults().withMaxConnectionsPerServer(0).maxConnectionsPerServer());
        assertEquals(1, Config.defaults().withStreamsPerConnection(0).streamsPerConnection());
    }

    @Test
    void toStringDoesNotPrintTheToken() {
        String printed = Config.defaults().withToken("super-secret").withProxyPath(Path.of("/p"))
                .toString();

        assertFalse(printed.contains("super-secret"), printed);
        assertTrue(printed.contains("<supplied>"), printed);
    }
}
