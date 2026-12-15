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
package io.gravitee.resource.oauth2.am;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.lenient;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import io.gravitee.el.TemplateEngine;
import io.gravitee.el.spel.context.SecuredResolver;
import io.gravitee.node.api.Node;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.oauth2.am.configuration.OAuth2ResourceConfiguration;
import io.gravitee.resource.oauth2.api.OAuth2Response;
import io.vertx.rxjava3.core.Vertx;
import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.StandardEnvironment;

/**
 * Starts the resource through doStart (configuration evaluation included) against an HTTPS authorization server whose
 * certificate is self-signed, and checks which SSL settings the HTTP client really uses.
 */
@ExtendWith(MockitoExtension.class)
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OAuth2AMResourceSslStartupTest {

    private static final String WARNING = "the authorization server certificate is not fully verified";
    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    @RegisterExtension
    static WireMockExtension wiremock = WireMockExtension.newInstance().options(wireMockConfig().dynamicPort().dynamicHttpsPort()).build();

    private static TemplateEngine templateEngine;

    @Mock
    private ApplicationContext applicationContext;

    @Mock
    private Node node;

    private ListAppender<ILoggingEvent> logs;
    private Vertx vertx;
    private OAuth2AMResource resource;

    @BeforeAll
    static void init() {
        SecuredResolver.initialize(null);
        templateEngine = TemplateEngine.templateEngine();
    }

    @BeforeEach
    void before() {
        lenient().when(applicationContext.getBean(Node.class)).thenReturn(node);
        vertx = Vertx.vertx();
        lenient().when(applicationContext.getBean(Vertx.class)).thenReturn(vertx);
        lenient().when(applicationContext.getEnvironment()).thenReturn(new StandardEnvironment());
        wiremock.stubFor(
            post(urlPathEqualTo("/domain/oauth/introspect")).willReturn(aResponse().withStatus(200).withBody("{\"active\":true}"))
        );

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(OAuth2AMResource.class)).addAppender(logs);
    }

    @AfterEach
    void after() throws Exception {
        ((Logger) LoggerFactory.getLogger(OAuth2AMResource.class)).detachAppender(logs);
        if (resource != null) {
            resource.doStop();
        }
        if (vertx != null) {
            vertx.close().blockingAwait();
        }
    }

    @Nested
    class Without_ssl_settings {

        @Test
        void should_refuse_an_untrusted_authorization_server() throws Exception {
            start(httpsConfiguration(""));

            assertThat(introspect().isSuccess()).isFalse();
            wiremock.verify(0, postRequestedFor(urlPathEqualTo("/domain/oauth/introspect")));
        }

        @Test
        void should_keep_secure_ssl_settings_after_configuration_evaluation() throws Exception {
            start(httpsConfiguration(""));

            assertThat(resource.configuration().getSslOptions().isTrustAll()).isFalse();
            assertThat(resource.configuration().getSslOptions().isHostnameVerifier()).isTrue();
        }

        @Test
        void should_refuse_an_untrusted_authorization_server_when_ssl_is_null() throws Exception {
            start(httpsConfiguration(",\"ssl\":null"));

            assertThat(introspect().isSuccess()).isFalse();
            wiremock.verify(0, postRequestedFor(urlPathEqualTo("/domain/oauth/introspect")));
        }

        @Test
        void should_not_log_a_warning() throws Exception {
            start(httpsConfiguration(""));

            assertThat(warnings()).isEmpty();
        }
    }

    @Nested
    class With_explicit_ssl_settings {

        @Test
        void should_reach_the_authorization_server_when_trust_all_is_enabled() throws Exception {
            start(httpsConfiguration(ssl(true, false)));

            assertThat(introspect().isSuccess()).isTrue();
        }

        @ParameterizedTest(name = "trustAll={0}, hostnameVerifier={1}")
        @CsvSource({ "true, false", "true, true", "false, false" })
        void should_warn_when_certificate_or_hostname_verification_is_disabled(boolean trustAll, boolean hostnameVerifier)
            throws Exception {
            start(httpsConfiguration(ssl(trustAll, hostnameVerifier)));

            assertThat(warnings()).singleElement().asString().contains("trustAll=" + trustAll, "hostnameVerifier=" + hostnameVerifier);
        }

        @Test
        void should_not_warn_with_secure_settings() throws Exception {
            start(httpsConfiguration(ssl(false, true)));

            assertThat(warnings()).isEmpty();
        }

        @Test
        void should_not_warn_for_an_http_authorization_server() throws Exception {
            start(configuration("http://localhost:" + wiremock.getPort(), ssl(true, false)));

            assertThat(warnings()).isEmpty();
        }
    }

    private String httpsConfiguration(String ssl) {
        return configuration("https://localhost:" + wiremock.getHttpsPort(), ssl);
    }

    private static String configuration(String serverUrl, String ssl) {
        return (
            "{\"serverURL\":\"" +
            serverUrl +
            "\",\"securityDomain\":\"domain\",\"clientId\":\"dummy-client\",\"clientSecret\":\"dummy-secret\",\"version\":\"V2_X\"" +
            ssl +
            "}"
        );
    }

    private void start(String configurationJson) throws Exception {
        resource = new OAuth2AMResource();
        resource.setApplicationContext(applicationContext);
        resource.setDeploymentContext(new TestDeploymentContext(templateEngine));
        Field configurationField = AbstractConfigurableResource.class.getDeclaredField("configuration");
        configurationField.setAccessible(true);
        configurationField.set(resource, MAPPER.readValue(configurationJson, OAuth2ResourceConfiguration.class));
        resource.doStart();
    }

    private OAuth2Response introspect() throws Exception {
        CompletableFuture<OAuth2Response> response = new CompletableFuture<>();
        resource.introspect("a-token", response::complete);
        return response.get(10, TimeUnit.SECONDS);
    }

    private static String ssl(boolean trustAll, boolean hostnameVerifier) {
        return ",\"ssl\":{\"trustAll\":" + trustAll + ",\"hostnameVerifier\":" + hostnameVerifier + "}";
    }

    private List<String> warnings() {
        return logs.list
            .stream()
            .filter(event -> event.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .filter(message -> message.contains(WARNING))
            .toList();
    }
}
