## [6.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/6.0.0...6.0.1) (2026-12-16)


### Bug Fixes

* verify the authorization server certificate and hostname by default ([633cccd](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/633cccddeb74bfd78d2c43206c77e3eaf9d4c50b))

# [6.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/5.1.0...6.0.0) (2026-09-15)


### Features

* support OAuth 2.0 Token Exchange (RFC 8693) ([88aa036](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/88aa036d0d3b202810a57b0d6377418f3dd5befa))


### BREAKING CHANGES

* requires APIM 4.12.18 or later. The resource now references
resource-oauth2-provider-api 1.6.0 types in its class signature, so on a
gateway shipping 1.5.1 (APIM 4.12.0 to 4.12.17) the class fails to load and
the resource, including introspection, is not instantiated. Pinning the
dependency does not change that: it only affects the compile classpath.

# [5.1.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/5.0.0...5.1.0) (2026-09-11)


### Features

* **schema:** split configuration into introspection and userinfo variants ([b126fe1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/b126fe15bc5d4cac5fc243dcc7d3a86a05f0d537))

# [5.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/4.0.1...5.0.0) (2026-06-24)


### Bug Fixes

* bump apim dependency to 4.12.0-milestone.1 ([d3d94b5](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/d3d94b5d76c9eab4a83a4785882159590266ea16))
* include the scopes when returning the protected resource metadata from the oauth2 policy ([bd17324](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/bd17324bc8dfa07bcf7430a135c560dc12ad0fab))


### Features

* vertx 5 upgrade ([2737dd1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/2737dd196526a10b1360f2b93097e47d3b391848))


### BREAKING CHANGES

* requires Vertx 5

## [4.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/4.0.0...4.0.1) (2026-04-16)


### Bug Fixes

* include the scopes when returning the protected resource metadata from the oauth2 policy ([297a65f](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/297a65f81d098c9d17702f25adfc5d56f26c2985))

# [4.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/3.1.0...4.0.0) (2025-12-11)


### Bug Fixes

* keep ssl settings for backward compatibility ([1ea4270](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/1ea4270d5d1591fe65a946df329873bd023af97b))
* return an empty list instead of null for the OAuth2ResourceMetadata.scopesSupported ([25e4f54](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/25e4f54efd06fb4d0fe7ab2ebb77dc5ba591a2dc))


### Documentation

* update the README.adoc file after breaking change ([ea51cf6](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/ea51cf6cd8e9b65cec0b3a8c8c1a0a16b7a350a6))


### Features

* add compatibility with gravitee-secret-api ([a933bd0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/a933bd0f182d499c0f0d82fc0086134b2260cf95))
* add the OAuth2AMResource.getProtectedResourceMetadata() method ([b366184](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/b3661845c367604ee31af70c5b0efb165e951906))
* use common http client, http proxy and ssl configuration ([7485dc9](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/7485dc91d222eb42d7662c7a6817769c03e6c6ba))


### BREAKING CHANGES

* bump gravitee-parent
* require APIM 4.10.x

# [4.0.0-alpha.4](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/4.0.0-alpha.3...4.0.0-alpha.4) (2025-12-10)


### Bug Fixes

* keep ssl settings for backward compatibility ([1ea4270](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/1ea4270d5d1591fe65a946df329873bd023af97b))
    - This introduces a default SSL setting to prevent breaking existing APIs that relied on `hostnameVerifier: false` and `trustAll: true` (the legacy default setting). The new version does not default to the permissive `trustAll` setting, requiring explicit user configuration. However, legacy configurations will continue to use the less secure version to ensure backward compatibility.
  

# [4.0.0-alpha.3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/4.0.0-alpha.2...4.0.0-alpha.3) (2025-12-09)


### Bug Fixes

* return an empty list instead of null for the OAuth2ResourceMetadata.scopesSupported ([25e4f54](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/25e4f54efd06fb4d0fe7ab2ebb77dc5ba591a2dc))

# [4.0.0-alpha.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/4.0.0-alpha.1...4.0.0-alpha.2) (2025-12-08)


### Features

* add compatibility with gravitee-secret-api ([a933bd0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/a933bd0f182d499c0f0d82fc0086134b2260cf95))
* use common http client, http proxy and ssl configuration ([7485dc9](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/7485dc91d222eb42d7662c7a6817769c03e6c6ba))


### BREAKING CHANGES

* bump gravitee-parent

# [4.0.0-alpha.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/3.2.0-alpha.1...4.0.0-alpha.1) (2025-12-05)


### Documentation

* update the README.adoc file after breaking change ([ea51cf6](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/ea51cf6cd8e9b65cec0b3a8c8c1a0a16b7a350a6))


### BREAKING CHANGES

* require APIM 4.10.x

# [3.2.0-alpha.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/3.1.0...3.2.0-alpha.1) (2025-12-03)


### Features

* add the OAuth2AMResource.getProtectedResourceMetadata() method ([b366184](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/b3661845c367604ee31af70c5b0efb165e951906))

# [3.1.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/3.0.0...3.1.0) (2025-11-19)


### Features

* allow to configure max concurrent connections ([9b5e2b6](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/9b5e2b6058326ef1a720e14412eade1756f0f699))

# [3.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/2.1.0...3.0.0) (2024-12-16)


### Bug Fixes

* lint project after parent update ([cbbaaba](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/cbbaaba44cee3a62805445995fc024c8acb3383c))
* use VertxProxyOptionsUtils from gravitee node ([4f49a3d](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/4f49a3d38d9707cba13c403b23f260e33badecd4))


### BREAKING CHANGES

* require APIM 4.4.x

# [2.1.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/2.0.2...2.1.0) (2024-07-11)


### Features

* rework schema-form to use new GioJsonSchema Ui component ([ea3a932](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/ea3a93244adbc8cead964bf9e9be2269e76d5f38))

## [2.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/2.0.1...2.0.2) (2024-03-21)


### Bug Fixes

* **deps:** update dependency io.gravitee.gateway:gravitee-gateway-api to v1.47.1 ([f58a2cc](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/f58a2cc6e015d69b65370ecc8ef746bee67a3246))

## [2.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/2.0.0...2.0.1) (2023-11-23)


### Bug Fixes

* use a throwable in the Oauth2Response on technical error for introspection ([c13a525](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/c13a52541dc4185a017c7cda39a53d1616a5329a))
* use a throwable in the UserInfoResponse on technical error for userInfo ([9814a5f](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/9814a5f6720fdf179f9098d11a5a1762fdc652ff))

# [2.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/1.14.2...2.0.0) (2022-05-24)


### Code Refactoring

* use common vertx proxy options factory ([4dd0175](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/4dd01756f92c044e6e3d76a403fb0b0d7c78dc2d))


### BREAKING CHANGES

* this version requires APIM in version 3.18 and upper

## [1.14.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/compare/1.14.1...1.14.2) (2022-04-05)


### Bug Fixes

* change default version of AM server to v3 ([87706c0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-am/commit/87706c01a5064ded6a30fe1a1999464bc5e9f958))
