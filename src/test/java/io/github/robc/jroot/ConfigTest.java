package io.github.robc.jroot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The settings a service needs, which a command never asks for: how many
 * connections to keep, how long an idle one is kept, and what the server has
 * to prove about itself.
 */
class ConfigTest {

    @Test
    void theDefaultsAreTheOnesACommandWants() {
        Config config = Config.defaults();
        assertEquals(1, config.maxConnectionsPerServer(), "one connection per server, as before");
        assertEquals(64, config.streamsPerConnection());
        assertEquals(Duration.ZERO, config.idleTimeout(), "zero is for ever, as before");
        assertTrue(config.expectedServerNames().isEmpty());
    }

    @Test
    void aPoolOfNoConnectionsIsAPoolOfOne() {
        assertEquals(1, Config.defaults().withMaxConnectionsPerServer(0).maxConnectionsPerServer());
        assertEquals(1, Config.defaults().withMaxConnectionsPerServer(-3).maxConnectionsPerServer());
        assertEquals(4, Config.defaults().withMaxConnectionsPerServer(4).maxConnectionsPerServer());
        assertEquals(1, Config.defaults().withStreamsPerConnection(0).streamsPerConnection());
    }

    @Test
    void anIdleTimeoutThatHasAlreadyPassedIsNoTimeout() {
        assertEquals(Duration.ZERO,
                Config.defaults().withIdleTimeout(Duration.ofSeconds(-1)).idleTimeout());
        assertEquals(Duration.ofSeconds(30),
                Config.defaults().withIdleTimeout(Duration.ofSeconds(30)).idleTimeout());
    }

    @Test
    void expectedServerNamesAreCopiedAndKeptInOrder() {
        List<String> names = new ArrayList<>(List.of("eos-door.cern.ch", "eos-door.grid.cern.ch"));
        Config config = Config.defaults().withExpectedServerNames(names);
        names.add("something.example.org");
        assertEquals(List.of("eos-door.cern.ch", "eos-door.grid.cern.ch"),
                config.expectedServerNames(), "a configuration does not change under the caller");
        assertThrows(UnsupportedOperationException.class,
                () -> config.expectedServerNames().add("x"));
        assertEquals(List.of("one.example.org"),
                Config.defaults().withExpectedServerName("one.example.org").expectedServerNames());
    }

    @Test
    void aBuilderCarriesTheNewSettingsThrough() {
        Config config = Config.defaults().toBuilder()
                .maxConnectionsPerServer(8)
                .streamsPerConnection(32)
                .idleTimeout(Duration.ofMinutes(5))
                .expectedServerNames(List.of("a.example.org"))
                .build();
        Config copy = config.toBuilder().build();

        assertNotSame(config, copy);
        assertEquals(8, copy.maxConnectionsPerServer());
        assertEquals(32, copy.streamsPerConnection());
        assertEquals(Duration.ofMinutes(5), copy.idleTimeout());
        assertEquals(List.of("a.example.org"), copy.expectedServerNames());
    }

    @Test
    void theEnvironmentDoesNotInventAPool() {
        // XRD_SUBSTREAMSPERCHANNEL is about data streams inside one session and
        // has nothing to do with how many sessions there are.
        Config config = Config.fromEnvironment();
        assertTrue(config.maxConnectionsPerServer() >= 1);
        assertEquals(Duration.ZERO, config.idleTimeout());
    }

    @Test
    void thePauseBeforeReopeningASessionIsConfigurable() {
        assertEquals(Duration.ofSeconds(2), Config.defaults().retryPause(),
                "the reference client's two seconds, unless a caller says otherwise");
        assertEquals(Duration.ZERO,
                Config.defaults().withRetryPause(Duration.ofMillis(-5)).retryPause(),
                "a pause that has already passed is no pause");
        assertEquals(Duration.ofMillis(50),
                Config.defaults().withRetryPause(Duration.ofMillis(50)).retryPause());
        assertEquals(Duration.ofMillis(50),
                Config.defaults().withRetryPause(Duration.ofMillis(50)).toBuilder().build()
                        .retryPause());
    }
}
