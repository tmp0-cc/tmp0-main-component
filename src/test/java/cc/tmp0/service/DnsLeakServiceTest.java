package cc.tmp0.service;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

class DnsLeakServiceTest {

    private final DnsLeakService service = new DnsLeakService("dns-test.example.org", "ns.example.org", 0);

    @Test
    void remembersWhoAsksForTheNamesOfATest() {
        String token = service.start();
        String name = service.namesOf(token).get(3);
        byte[] question = query(name.toUpperCase(), 1);

        byte[] answer = service.answer(question, "192.0.2.1");
        service.answer(query(service.namesOf(token).get(0), 28), "2001:db8::1");

        assertThat(service.resolversOf(token)).containsExactly("192.0.2.1", "2001:db8::1");
        assertThat(answer[3]).as("no such name").isEqualTo((byte) 3);
        assertThat(Arrays.copyOfRange(answer, 12, question.length)).as("question as it came")
                .isEqualTo(Arrays.copyOfRange(question, 12, question.length));
        assertThat(service.resolversOf(service.start())).as("other tests").isEmpty();
    }

    @Test
    void ignoresNamesItNeverHandedOut() {
        service.answer(query("aaaaaaaaaaaaaaaaaaaaaaaa0.dns-test.example.org", 1), "192.0.2.1");
        assertThat(service.resolversOf("aaaaaaaaaaaaaaaaaaaaaaaa")).isEmpty();
    }

    @Test
    void answersForItsOwnZoneOnly() {
        byte[] ns = service.answer(query("dns-test.example.org", 2), "192.0.2.1");
        assertThat(ns[3]).isZero();
        assertThat(ns[7]).as("answers").isEqualTo((byte) 1);
        assertThat(service.answer(query("dns-test.example.org", 1), "192.0.2.1")[3]).isZero();
        byte[] refused = service.answer(query("xdns-test.example.org", 1), "192.0.2.1");
        assertThat(refused[3]).isEqualTo((byte) 5);
        assertThat(refused[9]).isZero();
    }

    @Test
    void survivesBrokenPackets() {
        byte[] good = query(service.namesOf(service.start()).get(0), 1);
        byte[] response = good.clone();
        response[2] |= (byte) 0x80;
        assertThat(service.answer(response, "192.0.2.1")).as("never answers an answer").isNull();
        for (int length = 0; length < good.length; length++) {
            assertThat(service.answer(Arrays.copyOf(good, length), "192.0.2.1")).isNull();
        }
        for (int at = 12; at < good.length; at++) {
            for (int value = 0; value < 256; value++) {
                byte[] damaged = good.clone();
                damaged[at] = (byte) value;
                assertThatCode(() -> service.answer(damaged, "192.0.2.1")).doesNotThrowAnyException();
            }
        }
    }

    @Test
    void staysOffWithoutAZone() {
        DnsLeakService off = new DnsLeakService("", "", 0);
        off.open();
        assertThat(off.isEnabled()).isFalse();
    }

    private static byte[] query(String name, int type) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
        for (String label : name.split("\\.")) {
            out.write(label.length());
            out.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        }
        out.writeBytes(new byte[] {0, 0, (byte) type, 0, 1});
        return out.toByteArray();
    }
}
