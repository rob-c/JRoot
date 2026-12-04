package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.robc.jroot.wire.Types.DirEntry;
import io.github.robc.jroot.wire.Types.LocationInfo;
import io.github.robc.jroot.wire.Types.LoginInfo;
import io.github.robc.jroot.wire.Types.ProtocolInfo;
import io.github.robc.jroot.wire.Types.StatInfo;

/**
 * The bits of a stat line and a protocol reply, which is where a client
 * decides what a file is and what a server will accept. Getting one of these
 * wrong does not fail loudly — it sends a client down the wrong path.
 */
class TypesFlagsTest {

    private static StatInfo stat(int flags) {
        return new StatInfo("id", 100, flags, 7, "/f");
    }

    @Test
    void aStatWithNoFlagsIsAPlainReadableFile() {
        StatInfo stat = stat(0);
        assertFalse(stat.isDirectory());
        assertFalse(stat.isReadable());
        assertFalse(stat.isWritable());
        assertFalse(stat.isOffline());
    }

    @ParameterizedTest
    @CsvSource({
            "kXR_readable,true,false,false,false",
            "kXR_writable,false,true,false,false",
            "kXR_isDir,false,false,true,false",
            "kXR_offline,false,false,false,true"})
    void oneFlagSetsOneAnswer(String name, boolean readable, boolean writable, boolean dir,
            boolean offline) {
        int flag = switch (name) {
            case "kXR_readable" -> XrdConst.kXR_readable;
            case "kXR_writable" -> XrdConst.kXR_writable;
            case "kXR_isDir" -> XrdConst.kXR_isDir;
            default -> XrdConst.kXR_offline;
        };
        StatInfo stat = stat(flag);
        assertEquals(readable, stat.isReadable(), name);
        assertEquals(writable, stat.isWritable(), name);
        assertEquals(dir, stat.isDirectory(), name);
        assertEquals(offline, stat.isOffline(), name);
    }

    @Test
    void everyFlagTogetherStillSaysEachThingOnce() {
        StatInfo stat = stat(XrdConst.kXR_readable | XrdConst.kXR_writable
                | XrdConst.kXR_isDir | XrdConst.kXR_offline);
        assertTrue(stat.isReadable() && stat.isWritable() && stat.isDirectory() && stat.isOffline());
    }

    @Test
    void anEntryWithNoStatIsNotKnownToBeADirectory() {
        DirEntry entry = new DirEntry("a", "/store", Optional.empty());
        assertFalse(entry.isDirectory(), "an entry that carries no stat cannot claim to be one");
    }

    @Test
    void anEntryWhoseStatSaysDirectoryIsOne() {
        DirEntry entry = new DirEntry("d", "/store",
                Optional.of(stat(XrdConst.kXR_isDir)));
        assertTrue(entry.isDirectory());
    }

    @ParameterizedTest
    @CsvSource({"S,r,true,false", "s,r,true,false", "M,r,false,true", "m,r,false,true"})
    void aLocateTokenSaysWhetherItIsAServerOrAManager(char type, char access,
            boolean server, boolean manager) {
        LocationInfo location = new LocationInfo("host:1094", type, access);
        assertEquals(server, location.isServer(), "type " + type);
        assertEquals(manager, location.isManager(), "type " + type);
    }

    @Test
    void onlyTheWriteAccessCharacterIsWritable() {
        assertTrue(new LocationInfo("h:1", 'S', 'w').isWritable());
        assertFalse(new LocationInfo("h:1", 'S', 'r').isWritable());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, XrdConst.kXR_ableTLS, XrdConst.kXR_haveTLS, XrdConst.kXR_tlsSess,
            XrdConst.kXR_tlsData, XrdConst.kXR_tlsLogin, XrdConst.kXR_gotoTLS, XrdConst.kXR_secreqs})
    void everySingleProtocolFlagIsReadAsItself(int flags) {
        ProtocolInfo protocol = new ProtocolInfo(XrdConst.kXR_PROTOCOLVERSION, flags,
                XrdConst.kXR_secNone, 0, 0, Map.of());

        assertEquals((flags & XrdConst.kXR_haveTLS) != 0, protocol.hasTls(), "haveTLS");
        assertEquals((flags & (XrdConst.kXR_gotoTLS | XrdConst.kXR_tlsLogin
                | XrdConst.kXR_tlsSess | XrdConst.kXR_tlsData)) != 0, protocol.demandsTls(),
                "any of the four upgrade bits demands TLS");
    }

    @Test
    void aServerOfferingNoTlsIsNeverAskedToUpgrade() {
        ProtocolInfo none = ProtocolInfo.NONE;
        assertFalse(none.hasTls());
        assertFalse(none.demandsTls());
        assertEquals(XrdConst.kXR_secNone, none.securityLevel());
        assertTrue(none.securityOverrides().isEmpty());
    }

    @ParameterizedTest
    @CsvSource({
            "'&P=gsi,v:10400&P=unix',2",
            "'&P=gsi',1",
            "'',0",
            "'&P=ztn&P=krb5&P=sss',3"})
    void aLoginReplyListsWhatTheServerWillAccept(String sec, int count) {
        LoginInfo login = new LoginInfo(new byte[16], sec);
        assertEquals(count, login.mechanisms().size(), sec);
    }

    @Test
    void theMechanismsComeBackInTheServersOrderOfPreference() {
        LoginInfo login = new LoginInfo(new byte[16], "&P=gsi,v:10400&P=unix&P=ztn");
        assertEquals(List.of("gsi", "unix", "ztn"), login.mechanisms(),
                "the server's order is its preference and must not be sorted");
    }

    @ParameterizedTest
    @CsvSource({"true,0", "false,1"})
    void aStatusFrameIsFinalOnlyWhenItSaysSo(boolean last, int responseType) {
        Types.StatusInfo status = new Types.StatusInfo(0, 1, XrdConst.kXR_pgread, responseType,
                0, new byte[0]);
        assertEquals(last, status.isFinal(), "response type " + responseType);
    }
}
