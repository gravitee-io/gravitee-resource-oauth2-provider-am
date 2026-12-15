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

import io.gravitee.common.http.HttpHeaders;
import io.gravitee.common.http.HttpStatusCode;
import io.gravitee.common.http.MediaType;
import io.gravitee.common.utils.UUID;
import io.gravitee.gateway.api.handler.Handler;
import io.gravitee.gateway.reactive.api.context.DeploymentContext;
import io.gravitee.node.api.Node;
import io.gravitee.node.api.utils.NodeUtils;
import io.gravitee.node.container.spring.SpringEnvironmentConfiguration;
import io.gravitee.node.vertx.client.http.VertxHttpClientFactory;
import io.gravitee.plugin.mappers.HttpClientOptionsMapper;
import io.gravitee.plugin.mappers.HttpProxyOptionsMapper;
import io.gravitee.plugin.mappers.SslOptionsMapper;
import io.gravitee.resource.oauth2.am.configuration.OAuth2ResourceConfiguration;
import io.gravitee.resource.oauth2.am.configuration.OAuth2ResourceConfigurationEvaluator;
import io.gravitee.resource.oauth2.api.OAuth2Resource;
import io.gravitee.resource.oauth2.api.OAuth2ResourceException;
import io.gravitee.resource.oauth2.api.OAuth2ResourceMetadata;
import io.gravitee.resource.oauth2.api.OAuth2Response;
import io.gravitee.resource.oauth2.api.openid.UserInfoResponse;
import io.gravitee.resource.oauth2.api.tokenexchange.TokenExchangeRequest;
import io.gravitee.resource.oauth2.api.tokenexchange.TokenExchangeResponse;
import io.vertx.core.http.*;
import io.vertx.core.json.JsonObject;
import io.vertx.rxjava3.core.Vertx;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import javax.inject.Inject;
import lombok.CustomLog;
import lombok.Setter;
import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author GraviteeSource Team
 */
@CustomLog
public class OAuth2AMResource extends OAuth2Resource<OAuth2ResourceConfiguration> implements ApplicationContextAware {

    private static final String HTTPS_SCHEME = "https";

    private static final String AUTHORIZATION_HEADER_BASIC_SCHEME = "Basic ";
    private static final String AUTHORIZATION_HEADER_BEARER_SCHEME = "Bearer ";
    private static final char AUTHORIZATION_HEADER_VALUE_BASE64_SEPARATOR = ':';

    private static final String CHECK_TOKEN_ENDPOINT = "/oauth/check_token";
    private static final String INTROSPECT_ENDPOINT_V2 = "/oauth/introspect";
    private static final String TOKEN_ENDPOINT = "/oauth/token";

    private static final String USERINFO_ENDPOINT = "/userinfo";
    private static final String USERINFO_ENDPOINT_V2 = "/oidc/userinfo";

    private static final String INTROSPECTION_ACTIVE_INDICATOR = "active";

    private static final String TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
    private static final String[] REQUIRED_TOKEN_EXCHANGE_FIELDS = { "access_token", "issued_token_type", "token_type" };

    private static final String PATH_SEPARATOR = "/";
    private ApplicationContext applicationContext;

    private HttpClient httpClient;

    private String userAgent;

    private String introspectionEndpointURI;
    private String introspectionEndpointAuthorization;
    private String userInfoEndpointURI;
    private String tokenExchangeEndpointURI;
    private OAuth2ResourceConfiguration configuration;

    @Inject
    @Setter
    private DeploymentContext deploymentContext;

    @Override
    public OAuth2ResourceConfiguration configuration() {
        if (configuration == null) {
            return super.configuration();
        }
        return configuration;
    }

    @Override
    protected void doStart() throws Exception {
        super.doStart();

        configuration = new OAuth2ResourceConfigurationEvaluator(configuration()).evalNow(deploymentContext);

        log.info("Starting an OAuth2 resource using Gravitee.io Access Management server at {}", configuration().getServerURL());

        URL introspectionUrl = new URL(configuration().getServerURL());

        int authorizationServerPort = introspectionUrl.getPort() != -1
            ? introspectionUrl.getPort()
            : (HTTPS_SCHEME.equals(introspectionUrl.getProtocol()) ? 443 : 80);

        // URI.getHost does not support '_' in the name, so we are using an intermediate URL to get the final host
        String authorizationServerHost = introspectionUrl.getHost();

        var target = new URL(introspectionUrl.getProtocol(), authorizationServerHost, authorizationServerPort, introspectionUrl.getFile());

        var sslOptions = configuration().getSslOptions();
        if (HTTPS_SCHEME.equals(target.getProtocol()) && (sslOptions.isTrustAll() || !sslOptions.isHostnameVerifier())) {
            log.warn(
                "OAuth2 resource for {} is configured with trustAll={} and hostnameVerifier={}: the authorization server certificate is not fully verified",
                target.getHost(),
                sslOptions.isTrustAll(),
                sslOptions.isHostnameVerifier()
            );
        }

        httpClient = VertxHttpClientFactory.builder()
            .vertx(applicationContext.getBean(Vertx.class))
            .nodeConfiguration(new SpringEnvironmentConfiguration(applicationContext.getEnvironment()))
            .defaultTarget(target.toString())
            .httpOptions(HttpClientOptionsMapper.INSTANCE.map(configuration().getHttpClientOptions()))
            .sslOptions(SslOptionsMapper.INSTANCE.map(configuration().getSslOptions()))
            .proxyOptions(HttpProxyOptionsMapper.INSTANCE.map(configuration().getHttpProxyOptions()))
            .build()
            .createHttpClient()
            .getDelegate();

        introspectionEndpointAuthorization =
            AUTHORIZATION_HEADER_BASIC_SCHEME +
            Base64.getEncoder().encodeToString(
                (configuration().getClientId() + AUTHORIZATION_HEADER_VALUE_BASE64_SEPARATOR + configuration().getClientSecret()).getBytes(
                    StandardCharsets.UTF_8
                )
            );

        String path = (!introspectionUrl.getPath().isEmpty()) ? introspectionUrl.getPath() : PATH_SEPARATOR;
        if (!path.endsWith(PATH_SEPARATOR)) {
            path += PATH_SEPARATOR;
        }

        // Prepare userinfo and introspection endpoints
        if (configuration().getVersion() == OAuth2ResourceConfiguration.Version.V1_X) {
            introspectionEndpointURI = path + configuration().getSecurityDomain() + CHECK_TOKEN_ENDPOINT;

            userInfoEndpointURI = path + configuration().getSecurityDomain() + USERINFO_ENDPOINT;
        } else {
            introspectionEndpointURI = path + configuration().getSecurityDomain() + INTROSPECT_ENDPOINT_V2;

            userInfoEndpointURI = path + configuration().getSecurityDomain() + USERINFO_ENDPOINT_V2;
        }

        // The token endpoint is the same across AM versions
        tokenExchangeEndpointURI = path + configuration().getSecurityDomain() + TOKEN_ENDPOINT;

        userAgent = NodeUtils.userAgent(applicationContext.getBean(Node.class));
    }

    @Override
    protected void doStop() throws Exception {
        super.doStop();
        try {
            httpClient.close();
        } catch (IllegalStateException ise) {
            log.warn(ise.getMessage());
        }
    }

    @Override
    public void introspect(String accessToken, Handler<OAuth2Response> responseHandler) {
        log.debug("Introspect access token by requesting {}", introspectionEndpointURI);

        final RequestOptions reqOptions = new RequestOptions()
            .setMethod(HttpMethod.POST)
            .setURI(introspectionEndpointURI)
            .putHeader(HttpHeaders.USER_AGENT, userAgent)
            .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
            .putHeader(HttpHeaders.AUTHORIZATION, introspectionEndpointAuthorization)
            .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
            .putHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED)
            .setTimeout(30000L);

        httpClient
            .request(reqOptions)
            .compose(request -> request.send("token=" + accessToken))
            .onFailure(event -> {
                log.debug("An error occurs while checking access token", event);
                responseHandler.handle(new OAuth2Response(event));
            })
            .onSuccess(response -> {
                log.debug("AM Introspection endpoint returns a response with a {} status code", response.statusCode());
                response
                    .body()
                    .onComplete(bodyResult -> {
                        if (bodyResult.failed()) {
                            log.debug("An error occurs while reading introspection response body", bodyResult.cause());
                            responseHandler.handle(new OAuth2Response(bodyResult.cause()));
                            return;
                        }
                        var buffer = bodyResult.result();
                        if (response.statusCode() == HttpStatusCode.OK_200) {
                            if (configuration().getVersion() == OAuth2ResourceConfiguration.Version.V1_X) {
                                responseHandler.handle(new OAuth2Response(true, buffer.toString()));
                            } else {
                                // Introspection Response from AM v2 always returns HTTP 200
                                // with an "active" boolean indicator of whether or not the presented token is currently active.
                                // retrieve active indicator
                                try {
                                    JsonObject jsonObject = buffer.toJsonObject();
                                    boolean active = jsonObject.getBoolean(INTROSPECTION_ACTIVE_INDICATOR, false);
                                    responseHandler.handle(
                                        new OAuth2Response(active, (active) ? buffer.toString() : "{\"error\": \"Invalid Access Token\"}")
                                    );
                                } catch (Exception e) {
                                    log.debug("An error occurs while parsing introspection response", e);
                                    responseHandler.handle(new OAuth2Response(e));
                                }
                            }
                        } else {
                            log.debug(
                                "An error occurs while checking access token. Request ends with status {}: {}",
                                response.statusCode(),
                                buffer.toString()
                            );
                            responseHandler.handle(
                                new OAuth2Response(new OAuth2ResourceException("An error occurs while checking access token"))
                            );
                        }
                    });
            });
    }

    @Override
    public void tokenExchange(TokenExchangeRequest tokenExchangeRequest, Handler<TokenExchangeResponse> responseHandler) {
        String validationError = validateTokenExchangeRequest(tokenExchangeRequest);
        if (validationError != null) {
            responseHandler.handle(new TokenExchangeResponse(new IllegalArgumentException(validationError)));
            return;
        }

        log.debug("Exchange token by requesting {}", tokenExchangeEndpointURI);

        final RequestOptions reqOptions = new RequestOptions()
            .setMethod(HttpMethod.POST)
            .setURI(tokenExchangeEndpointURI)
            .putHeader(HttpHeaders.USER_AGENT, userAgent)
            .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
            .putHeader(HttpHeaders.AUTHORIZATION, introspectionEndpointAuthorization)
            .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
            .putHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED)
            .setTimeout(30000L);

        httpClient
            .request(reqOptions)
            .compose(request -> request.send(toTokenExchangeFormBody(tokenExchangeRequest)))
            .onFailure(event -> {
                log.debug("An error occurs while exchanging OAuth2 token", event);
                responseHandler.handle(new TokenExchangeResponse(event));
            })
            .onSuccess(response ->
                response
                    .body()
                    .onComplete(bodyResult -> {
                        if (bodyResult.failed()) {
                            log.debug("An error occurs while reading token exchange response body", bodyResult.cause());
                            responseHandler.handle(new TokenExchangeResponse(bodyResult.cause()));
                            return;
                        }

                        String body = bodyResult.result().toString();
                        log.debug("AM token endpoint returns a response with a {} status code", response.statusCode());

                        if (response.statusCode() == HttpStatusCode.OK_200) {
                            handleTokenExchangeSuccess(body, responseHandler);
                        } else {
                            handleTokenExchangeError(response.statusCode(), body, responseHandler);
                        }
                    })
            );
    }

    /**
     * @return a message describing why the request cannot be performed, or {@code null} when it is valid.
     */
    private String validateTokenExchangeRequest(TokenExchangeRequest tokenExchangeRequest) {
        if (tokenExchangeRequest == null) {
            return "tokenExchangeRequest cannot be null";
        }
        if (tokenExchangeRequest.getSubjectToken() == null || tokenExchangeRequest.getSubjectToken().isBlank()) {
            return "subject_token is required";
        }
        if (tokenExchangeRequest.getSubjectTokenType() == null || tokenExchangeRequest.getSubjectTokenType().isBlank()) {
            return "subject_token_type is required";
        }
        return null;
    }

    private void handleTokenExchangeSuccess(String body, Handler<TokenExchangeResponse> responseHandler) {
        try {
            JsonObject payload = new JsonObject(body);

            // RFC 8693 section 2.2.1: access_token, issued_token_type and token_type are all REQUIRED
            for (String field : REQUIRED_TOKEN_EXCHANGE_FIELDS) {
                if (optionalString(payload, field) == null) {
                    responseHandler.handle(
                        new TokenExchangeResponse(new OAuth2ResourceException("Token exchange response does not contain " + field))
                    );
                    return;
                }
            }

            responseHandler.handle(
                TokenExchangeResponse.builder(
                    payload.getString("access_token"),
                    payload.getString("issued_token_type"),
                    payload.getString("token_type")
                )
                    .expiresIn(optionalLong(payload, "expires_in"))
                    .scope(optionalString(payload, "scope"))
                    .refreshToken(optionalString(payload, "refresh_token"))
                    .build()
            );
        } catch (Exception e) {
            // the body is the token payload: never log it
            log.debug("Unable to parse token exchange response payload", e);
            responseHandler.handle(new TokenExchangeResponse(e));
        }
    }

    /**
     * An optional field of the wrong type degrades to "absent" rather than failing an exchange that
     * already produced a usable access token. Numbers sent as strings ({@code "expires_in": "300"}) are
     * accepted, as several authorization servers emit them.
     */
    private static Long optionalLong(JsonObject payload, String field) {
        Object value = payload.getValue(field);
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String string) {
            try {
                return Long.parseLong(string.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static String optionalString(JsonObject payload, String field) {
        Object value = payload.getValue(field);
        return value instanceof String string && !string.isBlank() ? string : null;
    }

    /**
     * Surfaces the OAuth error returned by AM (RFC 6749 section 5.2, referenced by RFC 8693 section
     * 2.2.2) instead of a generic failure, so a misconfigured exchange can be diagnosed from the policy
     * error without reading the gateway logs.
     */
    private void handleTokenExchangeError(int statusCode, String body, Handler<TokenExchangeResponse> responseHandler) {
        String detail = null;
        try {
            JsonObject payload = new JsonObject(body);
            String error = payload.getString("error");
            if (error != null) {
                String description = payload.getString("error_description");
                detail = description != null ? error + ": " + description : error;
            }
        } catch (Exception e) {
            log.debug("Token exchange error response is not a valid JSON payload", e);
        }

        String message = detail != null
            ? "An error occurs while exchanging OAuth2 token (" + statusCode + " " + detail + ")"
            : "An error occurs while exchanging OAuth2 token (" + statusCode + ")";

        log.debug("An error occurs while exchanging OAuth2 token. Request ends with status {}: {}", statusCode, detail);
        responseHandler.handle(new TokenExchangeResponse(new OAuth2ResourceException(message)));
    }

    private String toTokenExchangeFormBody(TokenExchangeRequest tokenExchangeRequest) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", TOKEN_EXCHANGE_GRANT_TYPE);
        form.put("subject_token", tokenExchangeRequest.getSubjectToken());
        form.put("subject_token_type", tokenExchangeRequest.getSubjectTokenType());
        putIfPresent(form, "resource", tokenExchangeRequest.getResource());
        putIfPresent(form, "audience", tokenExchangeRequest.getAudience());
        putIfPresent(form, "scope", tokenExchangeRequest.getScope());
        putIfPresent(form, "requested_token_type", tokenExchangeRequest.getRequestedTokenType());
        putIfPresent(form, "actor_token", tokenExchangeRequest.getActorToken());
        putIfPresent(form, "actor_token_type", tokenExchangeRequest.getActorTokenType());

        return form
            .entrySet()
            .stream()
            .map(
                entry ->
                    URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) +
                    '=' +
                    URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8)
            )
            .collect(Collectors.joining("&"));
    }

    private static void putIfPresent(Map<String, String> form, String key, String value) {
        if (value != null && !value.isBlank()) {
            form.put(key, value);
        }
    }

    @Override
    public void userInfo(String accessToken, Handler<UserInfoResponse> responseHandler) {
        log.debug("Get userinfo from {}", userInfoEndpointURI);

        final RequestOptions reqOptions = new RequestOptions()
            .setMethod(HttpMethod.GET)
            .setURI(userInfoEndpointURI)
            .putHeader(HttpHeaders.USER_AGENT, userAgent)
            .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
            .putHeader(HttpHeaders.AUTHORIZATION, AUTHORIZATION_HEADER_BEARER_SCHEME + accessToken)
            .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON);

        httpClient
            .request(reqOptions)
            .compose(HttpClientRequest::send)
            .onFailure(event -> {
                log.debug("An error occurs while getting userinfo from access token", event);
                responseHandler.handle(new UserInfoResponse(event));
            })
            .onSuccess(response -> {
                response
                    .body()
                    .onComplete(bodyResult -> {
                        if (bodyResult.failed()) {
                            log.debug("An error occurs while reading userinfo response body", bodyResult.cause());
                            responseHandler.handle(new UserInfoResponse(bodyResult.cause()));
                            return;
                        }
                        var buffer = bodyResult.result();
                        log.debug("Userinfo endpoint returns a response with a {} status code", response.statusCode());

                        if (response.statusCode() == HttpStatusCode.OK_200) {
                            responseHandler.handle(new UserInfoResponse(true, buffer.toString()));
                        } else {
                            log.debug(
                                "An error occurs while getting userinfo from access token. Request ends with status {}: {}",
                                response.statusCode(),
                                buffer.toString()
                            );
                            responseHandler.handle(
                                new UserInfoResponse(
                                    new OAuth2ResourceException("An error occurs while getting userinfo from access token")
                                )
                            );
                        }
                    });
            });
    }

    @Override
    public String getUserClaim() {
        return configuration().getUserClaim();
    }

    @Override
    public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
        this.applicationContext = applicationContext;
    }

    @Override
    public OAuth2ResourceMetadata getProtectedResourceMetadata(String protectedResourceUri, List<String> scopesSupported) {
        URI authServerUri = URI.create(configuration().getServerURL() + "/" + configuration().getSecurityDomain() + "/oidc");
        String authorizationServer = authServerUri.normalize().toString().replaceAll("/+$", "");
        return new OAuth2ResourceMetadata(
            protectedResourceUri,
            List.of(authorizationServer),
            scopesSupported != null ? scopesSupported : List.of()
        );
    }
}
