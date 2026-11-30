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
        } catch (IllegalArgumentException e) {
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
                if (link.rel() != null && hasRel(link.rel(), rel)) {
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
        int i = 0;
        int length = header.length();
        while (i < length) {
            int start = header.indexOf('<', i);
            if (start < 0) {
                break;
            }
            int end = header.indexOf('>', start);
            if (end < 0) {
                break;
            }
            String target = header.substring(start + 1, end);
            i = end + 1;
            String rel = null;
            // parameters until the next comma outside quotes
            while (i < length && header.charAt(i) != ',') {
                if (header.charAt(i) != ';') {
                    i++;
                    continue;
                }
                int nameStart = ++i;
                while (i < length && header.charAt(i) != '=' && header.charAt(i) != ';' && header.charAt(i) != ',') {
                    i++;
                }
                String name = header.substring(nameStart, i).trim().toLowerCase(Locale.ROOT);
                String value = null;
                if (i < length && header.charAt(i) == '=') {
                    i++;
                    while (i < length && header.charAt(i) == ' ') {
                        i++;
                    }
                    StringBuilder builder = new StringBuilder();
                    if (i < length && header.charAt(i) == '"') {
                        i++;
                        while (i < length && header.charAt(i) != '"') {
                            if (header.charAt(i) == '\\' && i + 1 < length) {
                                i++;
                            }
                            builder.append(header.charAt(i++));
                        }
                        i++;
                    } else {
                        while (i < length && header.charAt(i) != ';' && header.charAt(i) != ',') {
                            builder.append(header.charAt(i++));
                        }
                    }
                    value = builder.toString().trim();
                }
                // the first occurrence of a parameter wins (RFC 8288 section 3)
                if ("rel".equals(name) && rel == null) {
                    rel = value;
                }
            }
            links.add(new LinkValue(target, rel));
            i++;
        }
        return links;
    }

    /**
     * A link of a {@code Link} header.
     *
     * @param target The target, as written
     * @param rel The value of the {@code rel} parameter, or {@code null}
     */
    record LinkValue(String target, @Nullable String rel) {
    }
}
