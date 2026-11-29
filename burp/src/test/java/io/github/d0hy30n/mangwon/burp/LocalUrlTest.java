package io.github.d0hy30n.mangwon.burp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LocalUrlTest {
    @ParameterizedTest
    @CsvSource({
            "http://127.0.0.1:7878, http://127.0.0.1:7878",
            "http://127.0.0.1:7878/, http://127.0.0.1:7878",
            "' HTTP://LOCALHOST:9000 ', http://localhost:9000",
            "http://[::1]:7878, http://[::1]:7878",
    })
    void acceptsLoopback(String in, String want) {
        assertEquals(want, LocalUrl.parse(in).toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://192.168.1.10:7878",          // LAN: the token would leave the machine
            "http://mangwon.example.com:7878",   // any hostname, including look-alikes
            "http://127.0.0.1.evil.test:7878",
            "http://localhost.evil.test:7878",
            "https://127.0.0.1:7878",            // serve speaks plain HTTP
            "http://127.0.0.1",                  // no port
            "http://user:pw@127.0.0.1:7878",     // userinfo
            "http://127.0.0.1:7878/api?x=1",     // path and query
            "not a url",
    })
    void refusesEverythingElse(String in) {
        assertThrows(IllegalArgumentException.class, () -> LocalUrl.parse(in));
    }
}
