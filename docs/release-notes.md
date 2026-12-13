![Logo](https://docs.swedenconnect.se/technical-framework/img/sweden-connect.png)

# opensaml-addons

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) 

---

## Release Notes

### 2.2.5

**Date:** _not yet released_

-

### 2.2.4

**Date:** 2026-12-13

- With OpenSAML 5.3, destroying a [MetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/MetadataProvider.java) no longer stopped the background refresh of metadata. Providers are now closed using `close()`, and `destroy()` and `isDestroyed()` are deprecated, since they are deprecated in the underlying Shibboleth libraries. See [#111](https://github.com/swedenconnect/opensaml-addons/issues/111).

- With strict validation, [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java) now enforces the requirements of the Web Browser SSO profile on the assertion: a bearer or holder-of-key subject confirmation with `NotOnOrAfter`, an audience restriction and an authentication statement. The assertion ID is also checked for replay. See [#116](https://github.com/swedenconnect/opensaml-addons/issues/116).

- The validation context passed to [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java) was applied to the response, but most of its parameters were ignored when the assertion was validated. The caller's parameters now take precedence for both the response and the assertion, including the setting for strict validation. See [#117](https://github.com/swedenconnect/opensaml-addons/issues/117).

- [InMemoryReplayChecker](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/replay/InMemoryReplayChecker.java) accepted an ID twice in a row after it had expired. See [#118](https://github.com/swedenconnect/opensaml-addons/issues/118).

- Validation of an assertion failed with a `NullPointerException` instead of a validation error when the IdP or SP metadata did not have a SAML 2.0 role descriptor and the Holder-of-key check was performed. See [#121](https://github.com/swedenconnect/opensaml-addons/issues/121).

- An authentication request was sent unsigned without any error when no signature algorithm could be used with the signing credential. Generating the request now fails if the IdP wants signed requests, and otherwise a warning is logged. A warning is also logged when the request is signed with an algorithm that the IdP does not list in its metadata. See [#122](https://github.com/swedenconnect/opensaml-addons/issues/122).

- Generating an authentication request could fail with a `NullPointerException` if the SP's own metadata was no longer found in the federation metadata, or if the IdP's SSO endpoint URL contained a query parameter without a value or a repeated parameter. The SP metadata is now read once, when the generator is initialized. See [#123](https://github.com/swedenconnect/opensaml-addons/issues/123).

- The builders for requests and metadata failed when the same `Extensions` element was passed to more than one object. The element is now copied, as for the other elements. See [#124](https://github.com/swedenconnect/opensaml-addons/issues/124).

- [ProxyMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/ProxyMetadataProvider.java) could return metadata that the wrapped resolver's own filter had rejected, for example after a failed signature check. The resolver's filter now runs before the filters of the provider. See [#125](https://github.com/swedenconnect/opensaml-addons/issues/125).

- Fixes in [CompositeMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/CompositeMetadataProvider.java): signature verification certificates given as a list were silently ignored and now give an error, the composite metadata is put together again when it has expired, updates of an underlying provider are no longer missed, and an expired provider no longer makes the composite metadata expired. See [#126](https://github.com/swedenconnect/opensaml-addons/issues/126).

- The methods that list the entities of a metadata provider included entities that were no longer valid, which `getEntityDescriptor` does not return. When valid metadata is required (the default), these entities are now left out of the listings. The composite metadata now also keeps the `validUntil` of each entity. See [#127](https://github.com/swedenconnect/opensaml-addons/issues/127).

- Concurrent calls to `getMetadataDOM()` of a metadata provider, or to `cloneDescriptor()` of a metadata container while it was being updated, could give wrong results or exceptions. These calls are now synchronized. See [#128](https://github.com/swedenconnect/opensaml-addons/issues/128).

- Signing a metadata container that has no signing credential now fails with a clear error, instead of returning the metadata unsigned or removing its existing signature. A warning is now also logged when metadata is downloaded without protection and the list of signature verification certificates is empty. See [#129](https://github.com/swedenconnect/opensaml-addons/issues/129).

- A boolean attribute value without a type, for example `TRUE`, was read as false unless it was written in lower case. A value without a type that only contains child elements is no longer returned as a string value. See [#130](https://github.com/swedenconnect/opensaml-addons/issues/130).

- When the metadata of a provider was a single `EntityDescriptor`, listing the IdPs or SPs returned the entity regardless of its role. See [#142](https://github.com/swedenconnect/opensaml-addons/issues/142).

### 2.2.3

**Date:** 2026-10-31

- [ScopeUtils](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/scope/ScopeUtils.java) used the first `@` character when splitting a scoped attribute value into its value and scope parts. A value that itself contained `@` (for example an email address) got the wrong scope and was rejected. The last `@` character is now used. See [#101](https://github.com/swedenconnect/opensaml-addons/issues/101).

- `isAuthorized` of [ScopeUtils](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/scope/ScopeUtils.java) required all values of a multi-valued scoped attribute (for example `orgAffiliation`) to have the same scope. Each value now only needs to match one of the scopes of the IdP. See [#102](https://github.com/swedenconnect/opensaml-addons/issues/102).

### 2.2.2

**Date:** 2026-10-30

- An INDETERMINATE validation result stopped the validation of a response or assertion, and the remaining steps were never run, while the result was still accepted by [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java). For example, a missing receive URL meant that the signature of the response was never checked. All validation steps are now run, and an INVALID result in any step makes the validation fail.

- The check of the `IssueInstant` of a response in [ResponseValidator](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/validation/ResponseValidator.java) was inverted. A response received more than 30 seconds (the allowed clock skew) after it was issued was rejected, while a response with an issue time up to 3.5 minutes in the future was accepted.

- The maximum SSO session age (`maxSessionAge`) of [ResponseValidationSettings](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/validation/ResponseValidationSettings.java) was never applied by [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java), so assertions from IdP sessions of any age were accepted.

- The SP metadata cache of [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java) was not thread safe. Also, if the SP metadata could not be found the first time, this was remembered for the lifetime of the processor.

- [ProxyMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/ProxyMetadataProvider.java) did not work when the wrapped resolver already had a metadata filter. Initialization either failed, or the provider's own filters (including signature validation) were not installed.

- The default `HttpClient` created by [HTTPMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/HTTPMetadataProvider.java) and [MDQMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/MDQMetadataProvider.java) was never closed, so each destroyed provider leaked a connection pool. The default client does not validate the TLS server certificate, and a warning is now also logged when metadata is downloaded using HTTPS with this client without signature verification.

- `getMetadata()` of [MDQMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/MDQMetadataProvider.java) failed with an `IllegalArgumentException` when the in-memory cache was used and new entities had been fetched since the last call. It also returned metadata that had not been processed by the configured filters, and could miss newly fetched entities. The metadata is now built from copies of the resolved (and filtered) entities.

- `getMetadata()` of [CompositeMetadataProvider](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/provider/CompositeMetadataProvider.java) failed with a `NullPointerException` when one of the underlying providers had no metadata (for example after a failed download). Also, the composite metadata was not rebuilt when an MDQ or static provider got new metadata.

- The `dynamicParameter` and `addDynamicParameter` methods of [AbstractValidationParametersBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/common/validation/AbstractValidationParametersBuilder.java) added the parameter as a static parameter.

- `getMetadataCertificates` of [EntityDescriptorUtils](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/EntityDescriptorUtils.java) ignored certificates whose Base64 encoding contained line breaks, which is common in metadata.

- Passing `null` to `keyName` or `certificate` of [KeyDescriptorBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/KeyDescriptorBuilder.java) added an empty `KeyName` or `X509Certificate` element instead of removing the value.

- `attributeConsumingServices` of [SPSSODescriptorBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/SPSSODescriptorBuilder.java) and `requestedAttributes` of [AttributeConsumingServiceBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/AttributeConsumingServiceBuilder.java) returned `null` instead of the builder when given an empty value, which led to a `NullPointerException` in the next call.

- A `shibmd:Scope` element with `regexp="1"` was read as a non-regexp scope by [ScopeUnmarshaller](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/scope/impl/ScopeUnmarshaller.java), so scoped attributes matching the expression were rejected.

- [ScopeUtils](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/scope/ScopeUtils.java) and [ScopeBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/ScopeBuilder.java) failed for `shibmd:Scope` implementations other than the one in this library (for example the Shibboleth implementation) when the methods for the value and regexp attribute were inherited from a parent class.

- Generating an authentication request with the Holder-of-key requirement "if available" failed with an `IndexOutOfBoundsException` when the IdP had a Holder-of-key endpoint but the SP did not. [AbstractAuthnRequestGenerator](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/request/AbstractAuthnRequestGenerator.java) now uses the normal Web SSO profile in this case, and the default `AssertionConsumerService` resolver of [AuthnRequestGeneratorContext](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/request/AuthnRequestGeneratorContext.java) no longer fails on an empty list.

- [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java) failed with a `NullPointerException` when a response contained an encrypted assertion and no decrypter was configured. A `ResponseProcessingException` is now thrown.

- [ResponseProcessorImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessorImpl.java) failed with a `ClassCastException` when the received message was not a SAML Response (for example a `LogoutResponse`). A `ResponseProcessingException` is now thrown.

- `getAuthnContextClassUri()` of [ResponseProcessingResultImpl](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/response/ResponseProcessingResultImpl.java) failed with a `NullPointerException` when the `AuthnContext` had no `AuthnContextClassRef`.

- `hashCode()` of [LocalizedString](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/common/utils/LocalizedString.java) failed with a `NullPointerException` when the language or string was not set, and did not match `equals()`.

- [AuthnRequestBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/core/build/AuthnRequestBuilder.java) set the `ProtocolBinding` attribute to HTTP-POST even when `AssertionConsumerServiceIndex` was set. The SAML specification does not allow both attributes in the same request.

- Passing `null` to `extensions` of the [ExtensionsBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/core/build/ExtensionsBuilder.java) classes (for requests and [metadata](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/ExtensionsBuilder.java)) failed with a `NullPointerException` instead of removing all extensions.

- `keySize` and `oAEPparams` of [EncryptionMethodBuilder](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/build/EncryptionMethodBuilder.java) dropped the given value, which resulted in empty `KeySize` and `OAEPparams` elements in the metadata.

- [AbstractAuthnRequestGenerator](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/request/AbstractAuthnRequestGenerator.java) could select a Holder-of-key endpoint with a binding that is not supported (for example HTTP-Artifact), and then fail, instead of using another endpoint.

- `getAttribute` of [AttributeUtils](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/attribute/AttributeUtils.java) failed with a `NullPointerException` if the list held an attribute without a name. Also, an attribute value without a type declaration could not be read as a date if the time had no timezone.

- [AbstractSignableObjectValidator](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/common/validation/AbstractSignableObjectValidator.java) added the issuer to the signature validation criteria supplied by the caller. If the same criteria were reused for objects from another issuer, the signature was checked against the wrong issuer.

- [AbstractMetadataContainer](https://github.com/swedenconnect/opensaml-addons/blob/main/src/main/java/se/swedenconnect/opensaml/saml2/metadata/AbstractMetadataContainer.java) calculated an incorrect `validUntil` for very long validity periods (more than 68 years).

---

Copyright &copy; 2016-2026, [Sweden Connect](https://swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
