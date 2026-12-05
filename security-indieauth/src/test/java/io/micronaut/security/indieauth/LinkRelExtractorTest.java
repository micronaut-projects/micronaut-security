/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.indieauth;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class LinkRelExtractorTest {

    private static final URI BASE = URI.create("https://example.com/alice/");

    private static URI find(List<String> headers, String html, String rel) {
        Document document = html == null ? null : Jsoup.parse(html, BASE.toString());
        return LinkRelExtractor.find(headers, document, BASE, rel);
    }

    @Test
    void headers() {
        assertEquals(URI.create("https://example.com/meta"),
            find(List.of("<https://example.com/meta>; rel=\"indieauth-metadata\""), null, "indieauth-metadata"));
        assertEquals(URI.create("https://example.com/alice/meta"),
            find(List.of("<meta>; rel=indieauth-metadata"), null, "indieauth-metadata"));
        assertEquals(URI.create("https://a.example/2"),
            find(List.of("<https://a.example/1>; rel=\"me\", <https://a.example/2>; title=\"x, y\"; rel=\"Authorization_Endpoint other\""),
                null, "authorization_endpoint"));
        assertEquals(URI.create("https://a.example/first"),
            find(List.of("<https://a.example/first>; rel=x", "<https://a.example/second>; rel=x"), null, "x"));
        // the first rel parameter wins
        assertNull(find(List.of("<https://a.example/1>; rel=me; rel=x"), null, "x"));
        // a quoted value with an escaped quote, and a parameter without value
        assertEquals(URI.create("https://a.example/1"), find(List.of("<https://a.example/1>; title=\"a \\\" b\"; crossorigin; rel=x"), null, "x"));
        assertNull(find(List.of("<https://a.example/1>; title=x"), null, "x"));
        // optional whitespace around parameters
        assertEquals(URI.create("https://a.example/1"), find(List.of("<https://a.example/1> ; rel =  x ;title=y"), null, "x"));
        assertEquals(URI.create("https://a.example/2"), find(List.of("<https://a.example/1>; rel, <https://a.example/2>; rel=\"x"), null, "x"));
        assertNull(find(List.of("no link here", "<unterminated; rel=x"), null, "x"));
        assertNull(find(List.of(), null, "x"));
    }

    @Test
    void anchoredLinksAreSkipped() {
        // the context of an anchored link is another resource (RFC 8288 section 3.2)
        assertNull(find(List.of("<https://a.example/1>; rel=x; anchor=\"https://other.example/\""), null, "x"));
        assertNull(find(List.of("<https://a.example/1>; anchor=\"#section\"; rel=x"), null, "x"));
        // a later link without an anchor is still selected, in the same header or in another one
        assertEquals(URI.create("https://a.example/2"), find(List.of(
            "<https://a.example/1>; rel=x; anchor=\"https://other.example/\", <https://a.example/2>; rel=x"), null, "x"));
        assertEquals(URI.create("https://a.example/3"), find(List.of(
            "<https://a.example/1>; anchor=\"\"; rel=x", "<https://a.example/3>; rel=x"), null, "x"));
        // and the document is read when every header link is anchored
        assertEquals(URI.create("https://example.com/html"), find(List.of("<https://a.example/1>; rel=x; anchor=\"#a\""),
            "<html><head><link rel=\"x\" href=\"/html\"></head></html>", "x"));
    }

    @Test
    void horizontalTabsAreOptionalWhitespace() {
        // RFC 8288 section 3: OWS and BWS are spaces and horizontal tabs
        assertEquals(URI.create("https://a.example/1"), find(List.of("<https://a.example/1>;rel=\t\"x\""), null, "x"));
        assertEquals(URI.create("https://a.example/1"), find(List.of("<https://a.example/1>\t;\trel\t=\t \"x y\"\t;\ttitle=t"), null, "y"));
        assertEquals(URI.create("https://a.example/2"), find(List.of("<https://a.example/1>;\trel=\tz\t,\t<https://a.example/2>;\trel=\tx"), null, "x"));
    }

    @Test
    void headerBeforeDocument() {
        assertEquals(URI.create("https://a.example/header"), find(List.of("<https://a.example/header>; rel=x"),
            "<html><head><link rel=\"x\" href=\"https://a.example/html\"></head></html>", "x"));
        assertEquals(URI.create("https://a.example/html"), find(List.of("<https://a.example/header>; rel=y"),
            "<html><head><link rel=\"x\" href=\"https://a.example/html\"></head></html>", "x"));
    }

    @Test
    void documentHeadOnly() {
        assertEquals(URI.create("https://example.com/head"),
            find(List.of(), "<link rel=\"x\" href=\"/head\"><p>text</p><link rel=\"x\" href=\"/body\">", "x"));
        assertNull(find(List.of(), "<html><head><!-- <link rel=\"x\" href=\"/comment\"> --></head><body><link rel=\"x\" href=\"/body\"></body></html>", "x"));
        assertNull(find(List.of(), "<html><head><script>var a = '<link rel=\"x\" href=\"/script\">';</script></head></html>", "x"));
        assertNull(find(List.of(), "<html><head><link rel=\"x\"></head></html>", "x"));
    }

    @Test
    void invalidTarget() {
        assertNull(find(List.of("<https://a b/>; rel=x"), null, "x"));
    }
}
