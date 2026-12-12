/*
 * Copyright 2016-2026 Sweden Connect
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
package se.swedenconnect.opensaml.saml2.metadata.provider;

import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.httpclient.HttpClientBuilder;
import net.shibboleth.shared.httpclient.HttpClientSupport;
import net.shibboleth.shared.httpclient.TLSSocketFactoryBuilder;
import net.shibboleth.shared.primitive.AnnotationsSupport;
import net.shibboleth.shared.resolver.ResolverException;
import org.apache.commons.lang3.Validate;
import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.ssl.DefaultHostnameVerifier;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.filter.MetadataFilter;
import org.opensaml.saml.metadata.resolver.impl.FileBackedHTTPMetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.HTTPMetadataResolver;
import org.opensaml.security.httpclient.HttpClientSecurityParameters;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import java.io.Closeable;
import java.io.IOException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.List;

/**
 * A provider that downloads metadata from an HTTP resource.
 *
 * @author Martin Lindström (martin@idsec.se)
 * @see HTTPMetadataResolver
 * @see FileBackedHTTPMetadataResolver
 */
public class HTTPMetadataProvider extends AbstractMetadataProvider {

  /** Logging instance. */
  private static final Logger log = LoggerFactory.getLogger(HTTPMetadataProvider.class);

  /** The metadata resolver. */
  private final HTTPMetadataResolver metadataResolver;

  /** The {@code HttpClient} created by this provider (null if the client was supplied). Closed when the provider is closed. */
  private final HttpClient defaultHttpClient;

  /**
   * Creates a provider that periodically downloads data from the URL given by {@code metadataUrl}. If the
   * {@code backupFile} parameter is given the provider also stores the downloaded metadata on disk as backup.
   * <p>
   * This constructor will initialize the underlying {@code MetadataResolver} with a default {@code HttpClient} instance
   * that is initialized according to {@link #createDefaultHttpClient()}.
   * </p>
   *
   * @param metadataUrl the URL to use when downloading metadata
   * @param backupFile optional path to the file to where the provider should store downloaded metadata
   * @throws ResolverException if the supplied metadata URL is invalid
   */
  public HTTPMetadataProvider(final String metadataUrl, final String backupFile) throws ResolverException {
    this(metadataUrl, backupFile, createDefaultHttpClient(), true);
  }

  /**
   * Creates a provider that periodically downloads data from the URL given by {@code metadataUrl}. If the
   * {@code backupFile} parameter is given the provider also stores the downloaded metadata on disk as backup.
   *
   * @param metadataUrl the URL to use when downloading metadata
   * @param backupFile optional path to the file to where the provider should store downloaded metadata
   * @param httpClient the {@code HttpClient} that should be used to download the metadata
   * @throws ResolverException if the supplied metadata URL is invalid
   */
  public HTTPMetadataProvider(final String metadataUrl, final String backupFile, final HttpClient httpClient)
      throws ResolverException {
    this(metadataUrl, backupFile, httpClient, false);
  }

  /**
   * Creates a provider that periodically downloads data from the URL given by {@code metadataUrl}.
   *
   * @param metadataUrl the URL to use when downloading metadata
   * @param backupFile optional path to the file to where the provider should store downloaded metadata
   * @param httpClient the {@code HttpClient} that should be used to download the metadata
   * @param defaultHttpClient whether {@code httpClient} was created by this provider
   * @throws ResolverException if the supplied metadata URL is invalid
   */
  private HTTPMetadataProvider(final String metadataUrl, final String backupFile, final HttpClient httpClient,
      final boolean defaultHttpClient) throws ResolverException {
    Validate.notEmpty(metadataUrl, "metadataUrl must be set");
    Validate.notNull(httpClient, "httpClient must not be null");

    this.metadataResolver = backupFile != null
        ? new FileBackedHTTPMetadataResolver(httpClient, metadataUrl, backupFile)
        : new HTTPMetadataResolver(httpClient, metadataUrl);
    this.defaultHttpClient = defaultHttpClient ? httpClient : null;
  }

  /**
   * Creates a default {@link HttpClient} instance that uses system properties and sets a SSLSocketFactory that is
   * configured in a "no trust" mode, meaning that all peer certificates are accepted and no hostname check is made.
   * <p>
   * TLS security parameters, such as a trust engine, may later be added by assigning a configured
   * {@link HttpClientSecurityParameters} instance in the constructor.
   * </p>
   *
   * @return a default {@code HttpClient} instance
   * @throws ResolverException for errors creating the client
   */
  public static HttpClient createDefaultHttpClient() throws ResolverException {
    return createDefaultHttpClient(null, new NoopHostnameVerifier());
  }

  /**
   * Creates a {@link HttpClient} instance that sets up a trust manager that accepts all certificates supplied in the
   * {@code trustKeyStore} parameter. The {@code hostnameVerifier} parameter tells which hostname verifier that should
   * be used. If not supplied, a {@link DefaultHostnameVerifier} will be used.
   *
   * @param trustKeyStore a KeyStore holding the certificates that should be accepted (if null, all certificates are
   *     accepted)
   * @param hostnameVerifier the HostnameVerifier to use (if null a DefaultHostnameVerifier is used)
   * @return a HttpClient instance
   * @throws ResolverException for errors creating the client
   */
  public static HttpClient createDefaultHttpClient(final KeyStore trustKeyStore,
      final HostnameVerifier hostnameVerifier)
      throws ResolverException {

    try {
      final List<TrustManager> managers;
      if (trustKeyStore != null) {
        final TrustManagerFactory trustManagerFactory =
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustKeyStore);
        managers = Arrays.asList(trustManagerFactory.getTrustManagers());
      }
      else {
        managers = List.of(HttpClientSupport.buildNoTrustX509TrustManager());
      }

      final HostnameVerifier hnv = hostnameVerifier != null ? hostnameVerifier : new DefaultHostnameVerifier();

      final HttpClientBuilder builder = new HttpClientBuilder();
      builder.setUseSystemProperties(true);
      builder.setTLSSocketFactory(new TLSSocketFactoryBuilder()
          .setHostnameVerifier(hnv)
          .setTrustManagers(managers)
          .build());

      return builder.buildClient();
    }
    catch (final Exception e) {
      throw new ResolverException("Failed to initialize HttpClient", e);
    }
  }

  /** {@inheritDoc} */
  @Override
  public String getID() {
    return this.metadataResolver.getMetadataURI();
  }

  /** {@inheritDoc} */
  @Override
  public MetadataResolver getMetadataResolver() {
    return this.metadataResolver;
  }

  /** {@inheritDoc} */
  @Override
  protected void createMetadataResolver(final boolean requireValidMetadata, final boolean failFastInitialization,
      final MetadataFilter filter) throws ResolverException {

    this.metadataResolver.setId(this.getID());
    this.metadataResolver.setFailFastInitialization(failFastInitialization);
    this.metadataResolver.setRequireValidMetadata(requireValidMetadata);
    this.metadataResolver.setParserPool(XMLObjectProviderRegistrySupport.getParserPool());
    this.metadataResolver.setMetadataFilter(filter);
  }

  /** {@inheritDoc} */
  @Override
  protected void initializeMetadataResolver() throws ComponentInitializationException {

    warnIfUntrusted(this.metadataResolver.getMetadataURI(), this.defaultHttpClient != null,
        this.getSignatureVerificationCertificates() == null);

    this.metadataResolver.initialize();
  }

  /** {@inheritDoc} */
  @Override
  protected void destroyMetadataResolver() {
    if (this.metadataResolver != null) {
      AnnotationsSupport.callOnTeardownAnnotations(this.metadataResolver);
    }
    closeHttpClient(this.defaultHttpClient);
  }

  /**
   * Logs a warning if metadata is downloaded without any protection, i.e., signature verification is not configured
   * and the metadata is downloaded using HTTP, or using HTTPS with a default client (that does not validate the TLS
   * server certificate).
   *
   * @param url the metadata URL
   * @param defaultHttpClient whether a default {@code HttpClient} is used
   * @param noSignatureVerification whether signature verification is not configured
   */
  static void warnIfUntrusted(
      final String url, final boolean defaultHttpClient, final boolean noSignatureVerification) {
    if (url == null || !noSignatureVerification) {
      return;
    }
    if (url.startsWith("http:")) {
      log.warn("Metadata is downloaded from {} using HTTP and signature verification is not configured "
          + "- metadata cannot be trusted", url);
    }
    else if (url.startsWith("https:") && defaultHttpClient) {
      log.warn("Metadata is downloaded from {} using a client that does not validate the TLS server certificate, "
          + "and signature verification is not configured - metadata cannot be trusted", url);
    }
  }

  /**
   * Closes the supplied {@code HttpClient} if it is closeable.
   *
   * @param httpClient the client to close (may be null)
   */
  static void closeHttpClient(final HttpClient httpClient) {
    if (httpClient instanceof final Closeable closeable) {
      try {
        closeable.close();
      }
      catch (final IOException e) {
        log.debug("Failed to close HttpClient", e);
      }
    }
  }

}
