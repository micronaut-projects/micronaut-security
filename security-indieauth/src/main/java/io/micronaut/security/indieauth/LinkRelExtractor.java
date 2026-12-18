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

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Finds the target of a link relation in {@code Link} headers (<a href="https://www.rfc-editor.org/rfc/rfc8288">RFC 8288</a>)
 * and in the {@code <link>} elements of an HTML document. The first {@code Link} header takes precedence, followed by the
 * first {@code <link>} element in document order. Only the elements of the document head are read, so links in user
 * content, comments or scripts are ignored. Relative targets are resolved against the document URL.
 *
 * <p>A {@code Link} header value with an {@code anchor} parameter is never used: its context is another resource
 * (RFC 8288 section 3.2), and discovery does not resolve the anchor to compare it with the page. HTML {@code <link>}
 * elements have no such parameter; their context is always the document.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
final class LinkRelExtractor {

    private LinkRelExtractor() {
    }

    /**
     * @param links The values of the {@code Link} headers
     * @param document The HTML document, or {@code null}
     * @param documentUrl The URL of the document
     * @param rel The link relation
     * @return The target of the first link with the relation, or {@code null} if there is none or it is not a valid URL
     */
    static @Nullable URI find(List<String> links, @Nullable Document document, URI documentUrl, String rel) {
        String target = findInHeaders(links, rel);
        if (target == null && document != null) {
            target = findInDocument(document, rel);
        }
        if (target == null) {
            return null;
        }
        try {
            return documentUrl.resolve(target.strip());
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    private static @Nullable String findInDocument(Document document, String rel) {
        for (Element link : document.head().select("link[rel][href]")) {
            if (hasRel(link.attr("rel"), rel)) {
                return link.attr("href");
            }
        }
        return null;
    }

    private static @Nullable String findInHeaders(List<String> headers, String rel) {
        for (String header : headers) {
            for (LinkValue link : parse(header)) {
                String linkRel = link.rel();
                // a link with an anchor is about another resource (RFC 8288 section 3.2), not about the page
                if (!link.anchored() && linkRel != null && hasRel(linkRel, rel)) {
                    return link.target();
                }
            }
        }
        return null;
    }

    private static boolean hasRel(String relValue, String rel) {
        for (String value : relValue.trim().split("\\s+")) {
            if (value.toLowerCase(Locale.ROOT).equals(rel)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Parses the value of a {@code Link} header: {@code <target>; rel="a b"; other=x, <target2>; rel=c}.
     *
     * @param header The header value
     * @return The links, with the value of their {@code rel} parameter
     */
    static List<LinkValue> parse(String header) {
        List<LinkValue> links = new ArrayList<>();
        LinkParser parser = new LinkParser(header);
        for (LinkValue link = parser.next(); link != null; link = parser.next()) {
            links.add(link);
        }
        return links;
    }

    /**
     * A link of a {@code Link} header.
     *
     * @param target The target, as written
     * @param rel The value of the {@code rel} parameter, or {@code null}
     * @param anchored Whether the link has an {@code anchor} parameter, which makes another resource its context
     */
    record LinkValue(String target, @Nullable String rel, boolean anchored) {
    }

    /**
     * A parameter of a link: its lowercased name, and its value, or {@code null} if it has none.
     *
     * @param name The name
     * @param value The value
     */
    private record Parameter(String name, @Nullable String value) {
    }

    /**
     * Reads the links of a {@code Link} header one after the other.
     */
    private static final class LinkParser {

        private static final String REL = "rel";
        private static final String ANCHOR = "anchor";

        private final String header;
        private final int length;
        private int i;

        private LinkParser(String header) {
            this.header = header;
            this.length = header.length();
        }

        /**
         * @return The next link, or {@code null} if there is none
         */
        private @Nullable LinkValue next() {
            if (i >= length) {
                return null;
            }
            int start = header.indexOf('<', i);
            int end = start < 0 ? -1 : header.indexOf('>', start);
            if (end < 0) {
                return null;
            }
            String target = header.substring(start + 1, end);
            i = end + 1;
            return parameters(target);
        }

        /**
         * Reads the parameters of a link, until the next comma outside quotes.
         */
        private LinkValue parameters(String target) {
            String rel = null;
            boolean anchored = false;
            while (i < length && header.charAt(i) != ',') {
                char c = header.charAt(i++);
                if (c == ';') {
                    Parameter parameter = parameter();
                    // the first occurrence of a parameter wins (RFC 8288 section 3)
                    if (rel == null && REL.equals(parameter.name())) {
                        rel = parameter.value();
                    }
                    anchored |= ANCHOR.equals(parameter.name());
                }
            }
            i++;
            return new LinkValue(target, rel, anchored);
        }

        /**
         * Reads a parameter, from after its {@code ;} to before the next {@code ;} or {@code ,}.
         */
        private Parameter parameter() {
            int nameStart = i;
            while (i < length && !isAt('=') && !isAt(';') && !isAt(',')) {
                i++;
            }
            String name = header.substring(nameStart, i).trim().toLowerCase(Locale.ROOT);
            if (!isAt('=')) {
                return new Parameter(name, null);
            }
            i++;
            // optional whitespace, RFC 8288 section 3: spaces and horizontal tabs
            while (isAt(' ') || isAt('\t')) {
                i++;
            }
            String value = isAt('"') ? quotedString() : token();
            return new Parameter(name, value.trim());
        }

        private String quotedString() {
            StringBuilder builder = new StringBuilder();
            i++;
            while (i < length && !isAt('"')) {
                if (isAt('\\') && i + 1 < length) {
                    i++;
                }
                builder.append(header.charAt(i++));
            }
            i++;
            return builder.toString();
        }

        private String token() {
            int tokenStart = i;
            while (i < length && !isAt(';') && !isAt(',')) {
                i++;
            }
            return header.substring(tokenStart, i);
        }

        private boolean isAt(char c) {
            return i < length && header.charAt(i) == c;
        }
    }
}
