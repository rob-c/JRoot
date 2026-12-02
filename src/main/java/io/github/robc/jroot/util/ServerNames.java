package io.github.robc.jroot.util;

import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Whether a certificate is one for a host somebody asked for.
 *
 * <p>GSI's Diffie-Hellman exchange never carries the name of the server the
 * client dialled — the certificate is the only claim there is — so a client
 * that does not compare the two will accept a perfectly valid certificate for
 * any machine on the grid. XRootD's own clients compare the host in the URL,
 * and fall back to the reverse lookup of the address they connected to, which
 * is what makes a single name over several servers (a dCache door alias, say)
 * work when each server holds a certificate for its own name.
 *
 * <p>The rules here are the ones a TLS client uses, minus the parts that need
 * a name to be a DNS name at all: a subject common name counts when there is
 * no {@code dNSName} alternative, a leading {@code *.} in a name or a
 * certificate entry matches exactly one label, and an expected name that is an
 * IP literal is compared against the {@code iPAddress} alternatives.
 */
public final class ServerNames {

    /** Subject alternative name types (RFC 5280). */
    private static final int DNS_NAME = 2;
    private static final int IP_ADDRESS = 7;

    private ServerNames() {
    }

    /**
     * Whether {@code certificate} is one for any of {@code expected}, compared
     * case-insensitively. An empty list of expected names matches nothing —
     * asking whether a certificate is "for any host at all" is not a question
     * with a useful answer.
     */
    public static boolean matches(X509Certificate certificate, Collection<String> expected) {
        if (certificate == null || expected == null || expected.isEmpty()) {
            return false;
        }
        List<String> certificateNames = namesOf(certificate);
        for (String want : expected) {
            if (want == null || want.isBlank()) {
                continue;
            }
            for (String have : certificateNames) {
                if (matchesName(have, want)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Whether one name from a certificate covers {@code expected}, with the
     * wildcard rule TLS uses: {@code *.example.org} covers
     * {@code a.example.org} and not {@code a.b.example.org}.
     */
    public static boolean matchesName(String certificateName, String expected) {
        if (certificateName == null || expected == null) {
            return false;
        }
        String have = certificateName.trim().toLowerCase(Locale.ROOT);
        String want = expected.trim().toLowerCase(Locale.ROOT);
        // A name with a trailing dot is the same name.
        if (have.endsWith(".")) {
            have = have.substring(0, have.length() - 1);
        }
        if (want.endsWith(".")) {
            want = want.substring(0, want.length() - 1);
        }
        if (have.equals(want)) {
            return true;
        }
        if (!have.startsWith("*.")) {
            return false;
        }
        String suffix = have.substring(1);              // ".example.org"
        if (!want.endsWith(suffix)) {
            return false;
        }
        // The wildcard covers exactly one label: "a.example.org" but not
        // "a.b.example.org", and not the bare domain.
        String label = want.substring(0, want.length() - suffix.length());
        return !label.isEmpty() && label.indexOf('.') < 0;
    }

    /** Whether {@code name} is an IPv4 or IPv6 literal rather than a name. */
    public static boolean isIpLiteral(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        String bare = name.trim();
        if (bare.startsWith("[") && bare.endsWith("]")) {
            bare = bare.substring(1, bare.length() - 1);
        }
        if (bare.indexOf(':') >= 0) {
            return true;                                // an IPv6 literal, loose
        }
        String[] parts = bare.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Every name the certificate carries: the subject's common name (which
     * only counts when there is no {@code dNSName} alternative, as in
     * RFC 6125) and each alternative name of a type that can name a host.
     */
    private static List<String> namesOf(X509Certificate certificate) {
        List<String> names = new ArrayList<>();
        List<String> dnsNames = new ArrayList<>();
        try {
            Collection<List<?>> alternatives = certificate.getSubjectAlternativeNames();
            if (alternatives != null) {
                for (List<?> entry : alternatives) {
                    if (entry == null || entry.size() < 2) {
                        continue;
                    }
                    Object type = entry.get(0);
                    Object value = entry.get(1);
                    if (!(type instanceof Integer kind) || !(value instanceof String text)) {
                        continue;
                    }
                    if (kind == DNS_NAME) {
                        dnsNames.add(text);
                    } else if (kind == IP_ADDRESS) {
                        names.add(text);
                    }
                }
            }
        } catch (CertificateParsingException e) {
            // A certificate whose extensions will not parse has no names this
            // can trust; the CA check has already run and passed or failed on
            // its own terms.
        }
        names.addAll(dnsNames);
        if (dnsNames.isEmpty()) {
            String commonName = commonName(certificate);
            if (!commonName.isEmpty()) {
                names.add(commonName);
            }
        }
        return names;
    }

    /** The value of the last {@code CN=} in the subject, or {@code ""}. */
    public static String commonName(X509Certificate certificate) {
        return commonNameOf(certificate.getSubjectX500Principal().getName());
    }

    /**
     * The value of the last {@code CN=} in a distinguished name, or
     * {@code ""}. Package-visible so reading a name can be tested without
     * minting a certificate for every awkward subject.
     */
    static String commonNameOf(String dn) {
        if (dn == null) {
            return "";
        }
        String found = "";
        for (String part : splitDn(dn)) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                found = unescape(trimmed.substring(3).trim());
            }
        }
        return found;
    }

    /** Undo the backslash escapes a distinguished name uses inside a value. */
    private static String unescape(String value) {
        if (value.indexOf('\\') < 0) {
            return value;
        }
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' && i + 1 < value.length()) {
                out.append(value.charAt(++i));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    /** Splits a distinguished name on the commas that are not inside a value. */
    private static List<String> splitDn(String dn) {
        List<String> parts = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean escaped = false;
        for (int i = 0; i < dn.length(); i++) {
            char c = dn.charAt(i);
            if (escaped) {
                current.append(c);
                escaped = false;
            } else if (c == '\\') {
                current.append(c);
                escaped = true;
            } else if (c == ',') {
                parts.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        parts.add(current.toString());
        return parts;
    }
}
