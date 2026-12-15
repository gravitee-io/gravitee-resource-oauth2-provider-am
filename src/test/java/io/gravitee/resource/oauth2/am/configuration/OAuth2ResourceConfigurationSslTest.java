/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.resource.oauth2.am.configuration;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.gravitee.plugin.configurations.ssl.SslOptions;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OAuth2ResourceConfigurationSslTest {

    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static OAuth2ResourceConfiguration read(String json) throws Exception {
        return MAPPER.readValue(json, OAuth2ResourceConfiguration.class);
    }

    private static void assertSsl(OAuth2ResourceConfiguration configuration, boolean trustAll, boolean hostnameVerifier) {
        assertThat(configuration.getSslOptions()).isNotNull();
        assertThat(configuration.getSslOptions().isTrustAll()).isEqualTo(trustAll);
        assertThat(configuration.getSslOptions().isHostnameVerifier()).isEqualTo(hostnameVerifier);
    }

    @Nested
    class Without_ssl_settings {

        @Test
        void should_verify_certificates_and_hostname_when_ssl_is_absent() throws Exception {
            OAuth2ResourceConfiguration configuration = read("{\"serverURL\":\"https://as.example.com\"}");

            assertSsl(configuration, false, true);
        }

        @Test
        void should_verify_certificates_and_hostname_when_ssl_is_null() throws Exception {
            OAuth2ResourceConfiguration configuration = read("{\"serverURL\":\"https://as.example.com\",\"ssl\":null}");

            assertSsl(configuration, false, true);
        }

        @Test
        void should_verify_certificates_and_hostname_when_set_to_null_programmatically() {
            OAuth2ResourceConfiguration configuration = new OAuth2ResourceConfiguration();
            configuration.setSslOptions(null);

            assertSsl(configuration, false, true);
        }
    }

    @Nested
    class With_ssl_settings {

        @Test
        void should_keep_explicit_trust_all_and_disabled_hostname_verification() throws Exception {
            OAuth2ResourceConfiguration configuration = read(
                "{\"serverURL\":\"https://as.example.com\",\"ssl\":{\"trustAll\":true,\"hostnameVerifier\":false}}"
            );

            assertSsl(configuration, true, false);
        }

        @Test
        void should_keep_explicit_secure_settings() throws Exception {
            OAuth2ResourceConfiguration configuration = read(
                "{\"serverURL\":\"https://as.example.com\",\"ssl\":{\"trustAll\":false,\"hostnameVerifier\":true}}"
            );

            assertSsl(configuration, false, true);
        }

        @Test
        void should_use_secure_defaults_for_an_empty_ssl_object() throws Exception {
            OAuth2ResourceConfiguration configuration = read("{\"serverURL\":\"https://as.example.com\",\"ssl\":{}}");

            assertSsl(configuration, false, true);
        }
    }

    @Test
    void should_not_share_the_default_ssl_options_between_configurations() {
        SslOptions first = new OAuth2ResourceConfiguration().getSslOptions();
        SslOptions second = new OAuth2ResourceConfiguration().getSslOptions();

        assertThat(first).isNotSameAs(second);
    }
}
