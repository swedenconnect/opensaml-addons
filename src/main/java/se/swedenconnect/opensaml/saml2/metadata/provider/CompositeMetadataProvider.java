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

import jakarta.annotation.Nonnull;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.primitive.AnnotationsSupport;
import net.shibboleth.shared.resolver.ResolverException;
import net.shibboleth.shared.security.RandomIdentifierParameterSpec;
import net.shibboleth.shared.security.impl.RandomIdentifierGenerationStrategy;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.lang3.Validate;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.core.xml.io.UnmarshallingException;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.filter.MetadataFilter;
import org.opensaml.saml.metadata.resolver.impl.CompositeMetadataResolver;
import org.opensaml.saml.saml2.common.CacheableSAMLObject;
import org.opensaml.saml.saml2.common.TimeBoundSAMLObject;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.InvalidAlgorithmParameterException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * A metadata provider that collects its metadata from multiple sources (providers).
 * <p>
 * It is recommended that all providers installed have the {@code failFastInitialization} property set to {@code false}.
 * Otherwise a failing provider will shut down the entire compostite provider.
 * </p>
 *
 * @author Martin Lindström (martin.lindstrom@litsec.se)
 * @see CompositeMetadataResolver
 */
public class CompositeMetadataProvider extends AbstractMetadataProvider {

  /** Logging instance. */
  private static final Logger log = LoggerFactory.getLogger(CompositeMetadataProvider.class);

  /** The metadata resolver. */
  private CompositeMetadataResolverEx metadataResolver;

  /** The list of underlying metadata providers. */
  private final List<MetadataProvider> metadataProviders;

  /** The identifier for the provider. */
  private final String id;

  /** The time that this provider was initialized. */
  private Instant initTime;

  /** The downloaded metadata from all providers. */
  private EntitiesDescriptor compositeMetadata;

  /** The last update times of the underlying providers when the {@code compositeMetadata} was put together. */
  private List<Instant> providerLastUpdates;

  /**
   * Whether the {@code compositeMetadata} should be put together again when its {@code validUntil} has passed. This is
   * the case if the {@code validUntil} was in the future when the metadata was put together.
   */
  private boolean rebuildWhenExpired;

  /** Generates ID. */
  private final RandomIdentifierGenerationStrategy idGenerator;

  /** Duration telling for how long the metadata returned by {@link #getMetadata()} should be valid. */
  private Duration validity;

  /** Duration telling the cache duraction for the metadata returned by {@link #getMetadata()}. */
  private Duration cacheDuration;

  /**
   * Constructs a composite metadata provider by assigning it a list of provider instances that it shall read its
   * metadata from.
   * <p>
   * The {@code id} parameter will also by used as the {@code Name} attribute for the {@code EntitiesDescriptor} that
   * will be returned by {@link #getMetadata()}.
   * </p>
   *
   * @param id the identifier for the provider (may not be changed later on)
   * @param metadataProviders a list of providers
   */
  public CompositeMetadataProvider(final String id, final List<MetadataProvider> metadataProviders) {
    Validate.notNull(id, "id must not be null");
    Validate.notNull(metadataProviders, "metadataProviders must not be null");
    this.id = id;
    this.metadataProviders = metadataProviders;
    try {
      this.idGenerator = new RandomIdentifierGenerationStrategy(
          new RandomIdentifierParameterSpec(new SecureRandom(), 20, new Hex()));
    }
    catch (final InvalidAlgorithmParameterException e) {
      throw new RuntimeException(e);
    }
  }

  /**
   * Gets the underlying providers.
   *
   * @return a list of the underlying metadata providers
   */
  public List<MetadataProvider> getProviders() {
    return this.metadataProviders;
  }

  /** {@inheritDoc} */
  @Override
  public String getID() {
    return this.id;
  }

  /** {@inheritDoc} */
  @Override
  public MetadataResolver getMetadataResolver() {
    return this.metadataResolver;
  }

  /**
   * Collects all metadata from all underlying providers and creates an {@code EntitiesDescriptor} element. Any
   * duplicate entity ID:s will be removed.
   */
  @Override
  public synchronized XMLObject getMetadata() {

    final Instant lastUpdate = this.getLastUpdate();

    // Do we have any metadata?
    //
    if (lastUpdate == null) {
      log.debug("No metadata available for provider '{}'", this.getID());
      return null;
    }

    // Time to collect new metadata from the providers? This is the case if any of the providers has been updated
    // since the metadata was put together, or if the metadata has expired and a new collection gives a later
    // validUntil.
    //
    if (this.compositeMetadata == null
        || !this.getProviderLastUpdates().equals(this.providerLastUpdates)
        || (this.rebuildWhenExpired && this.compositeMetadata.getValidUntil() != null
        && !this.compositeMetadata.getValidUntil().isAfter(Instant.now()))) {

      this.collectMetadata();
    }
    return this.compositeMetadata;
  }

  /**
   * Gets the last update times of the underlying providers.
   *
   * @return a list of last update times (in the same order as the providers)
   */
  private List<Instant> getProviderLastUpdates() {
    return this.metadataProviders.stream()
        .map(MetadataProvider::getLastUpdate)
        .collect(Collectors.toList());
  }

  /**
   * Collects metadata from all underlying providers.
   */
  private synchronized void collectMetadata() {

    log.debug("Collecting composite metadata for {} ...", this.getID());

    // Saved before collecting, so that an update during the collection leads to a new collection.
    final List<Instant> lastUpdates = this.getProviderLastUpdates();
    final Instant now = Instant.now();

    final List<String> entityIds = new ArrayList<>();

    final EntitiesDescriptor metadata =
        (EntitiesDescriptor) XMLObjectSupport.buildXMLObject(EntitiesDescriptor.DEFAULT_ELEMENT_NAME);
    metadata.setName(this.getID());
    metadata.setID("metadata_" + this.idGenerator.generateIdentifier(true));

    // The validUntil and cacheDuration are calculated from the providers whose metadata has not expired. If the
    // metadata of all providers has expired, the latest validUntil is used.
    Instant calculatedValidUntil = null;
    Duration calculatedCacheDuration = null;
    boolean anyUnexpired = false;
    Instant latestExpiredValidUntil = null;
    Duration expiredCacheDuration = null;

    for (final MetadataProvider provider : this.metadataProviders) {
      if (this.validity == null || this.cacheDuration == null) {
        try {
          final XMLObject providerMetadata = provider.getMetadata();
          if (providerMetadata == null) {
            log.debug("No metadata available from provider '{}'", provider.getID());
            continue;
          }
          final Instant providerValidUntil = ((TimeBoundSAMLObject) providerMetadata).getValidUntil();
          final Duration providerCacheDuration = ((CacheableSAMLObject) providerMetadata).getCacheDuration();
          if (providerValidUntil != null && !providerValidUntil.isAfter(now)) {
            log.debug("Metadata from provider '{}' has expired", provider.getID());
            if (latestExpiredValidUntil == null || providerValidUntil.isAfter(latestExpiredValidUntil)) {
              latestExpiredValidUntil = providerValidUntil;
            }
            expiredCacheDuration = min(expiredCacheDuration, providerCacheDuration);
          }
          else {
            anyUnexpired = true;
            if (providerValidUntil != null
                && (calculatedValidUntil == null || providerValidUntil.isBefore(calculatedValidUntil))) {
              calculatedValidUntil = providerValidUntil;
            }
            calculatedCacheDuration = min(calculatedCacheDuration, providerCacheDuration);
          }
        }
        catch (final ResolverException e) {
          log.error("Error getting metadata from provider '{}'", provider.getID(), e);
          continue;
        }
      }

      for (final EntityDescriptor ed : provider.iterator()) {
        if (entityIds.contains(ed.getEntityID())) {
          log.warn(
              "EntityDescriptor for '{}' already exists in metadata. Entry read from provider '{}' will be ignored.",
              ed.getEntityID(), provider.getID());
          continue;
        }
        try {
          // Make a copy of the descriptor since we may want to modify it.
          final EntityDescriptor edCopy = XMLObjectSupport.cloneXMLObject(ed);

          // Remove signature and cacheDuration. The validUntil is kept so that the entity is left out of the
          // listings when it expires.
          edCopy.setSignature(null);
          edCopy.setCacheDuration(null);

          metadata.getEntityDescriptors().add(edCopy);
          entityIds.add(edCopy.getEntityID());
          log.trace("EntityDescriptor '{}' added to composite metadata", edCopy.getEntityID());
        }
        catch (final MarshallingException | UnmarshallingException e) {
          log.error("Error copying EntityDescriptor '{}', entry will not be included in metadata", ed.getEntityID(), e);
        }
      }
    }

    // Set the cacheDuration and validUntil
    //
    if (this.validity != null) {
      metadata.setValidUntil(now.plus(this.validity));
    }
    else {
      metadata.setValidUntil(anyUnexpired ? calculatedValidUntil : latestExpiredValidUntil);
    }
    if (this.cacheDuration != null) {
      metadata.setCacheDuration(this.cacheDuration);
    }
    else {
      metadata.setCacheDuration(anyUnexpired ? calculatedCacheDuration : expiredCacheDuration);
    }

    this.providerLastUpdates = lastUpdates;
    this.rebuildWhenExpired = metadata.getValidUntil() != null && metadata.getValidUntil().isAfter(now);
    this.compositeMetadata = metadata;
    log.info("Composite metadata for {} collected and compiled into EntitiesDescriptor", this.getID());
  }

  /**
   * Returns the smallest of the two durations, ignoring {@code null} values.
   *
   * @param d1 the first duration (may be null)
   * @param d2 the second duration (may be null)
   * @return the smallest duration, or null if both are null
   */
  private static Duration min(final Duration d1, final Duration d2) {
    if (d1 == null) {
      return d2;
    }
    if (d2 == null) {
      return d1;
    }
    return d1.compareTo(d2) <= 0 ? d1 : d2;
  }

  /** {@inheritDoc} */
  @Override
  public Instant getLastUpdate() {
    // We don't use the composite resolver's last update time since it only covers refreshable resolvers, and fails
    // if one of them has no metadata.
    Instant lastUpdate = null;
    for (final MetadataProvider provider : this.metadataProviders) {
      final Instant providerLastUpdate = provider.getLastUpdate();
      if (providerLastUpdate != null && (lastUpdate == null || providerLastUpdate.isAfter(lastUpdate))) {
        lastUpdate = providerLastUpdate;
      }
    }
    return Optional.ofNullable(lastUpdate).orElse(this.initTime);
  }

  /** {@inheritDoc} */
  @Override
  protected void createMetadataResolver(final boolean requireValidMetadata, final boolean failFastInitialization,
      final MetadataFilter filter)
      throws ResolverException {

    this.metadataResolver = new CompositeMetadataResolverEx();
    this.metadataResolver.setId(this.id);
    // We don't install the resolvers until initializeMetadataResolver().
  }

  /**
   * Returns {@code null} since the {@code CompositeMetadataResolver} doesn't perform any filtering.
   */
  @Override
  protected MetadataFilter createFilter() {
    return null;
  }

  /**
   * A list of provider ID:s for underlying providers that should be destroyed (by {@link #destroyMetadataResolver()}).
   * Only the providers that are initialized by this instance will be destroyed.
   */
  private final List<String> destroyList = new ArrayList<>();

  /** {@inheritDoc} */
  @Override
  protected void initializeMetadataResolver() throws ComponentInitializationException {
    log.debug("Initializing CompositeMetadataProvider ...");
    for (final MetadataProvider p : this.metadataProviders) {
      final String id = p.getID();
      if (p.isInitialized()) {
        log.debug("Underlying provider ({}) has already been initialized", id);
      }
      else {
        log.trace("Initializing underlying provider ({}) ...", id);
        p.initialize();
        this.destroyList.add(id);
        log.debug("Underlying provider ({}) successfully initialized", id);
      }
    }

    // OK, now we save the init time since we may use that to answer the getLastUpdate queries.
    //
    this.initTime = Instant.now();

    // At this point we know that all the underlying providers/resolvers have been initialized,
    // and we can install them.
    //
    final List<MetadataResolver> resolvers = this.metadataProviders
        .stream()
        .map(MetadataProvider::getMetadataResolver)
        .collect(Collectors.toList());

    if (resolvers.isEmpty()) {
      log.warn("No metadata sources installed for CompositeMetadataProvider '{}'", this.getID());
    }
    try {
      this.metadataResolver.setResolvers(resolvers);
    }
    catch (final ResolverException e) {
      throw new ComponentInitializationException("Failed to install resolvers", e);
    }

    this.metadataResolver.initialize();
    log.debug("CompositeMetadataProvider successfully initialized");
  }

  /** {@inheritDoc} */
  @Override
  protected void destroyMetadataResolver() {
    for (final MetadataProvider p : this.metadataProviders) {
      final String id = p.getID();
      try {
        if (this.destroyList.contains(id) && p.isInitialized() && !p.isClosed()) {
          p.close();
        }
      }
      catch (final Exception e) {
        log.error("Error while destroying underlying provider ({})", id, e);
      }
    }
    if (this.metadataResolver != null) {
      AnnotationsSupport.callOnTeardownAnnotations(this.metadataResolver);
    }
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setRequireValidMetadata(final boolean requireValidMetadata) {
    throw new UnsupportedOperationException("Cannot configure 'requireValidMetadata' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setFailFastInitialization(final boolean failFast) {
    throw new UnsupportedOperationException(
        "Cannot configure 'failFastInitialization' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setInclusionPredicates(final List<Predicate<EntityDescriptor>> inclusionPredicates) {
    throw new UnsupportedOperationException("Cannot configure 'inclusionPredicates' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setExclusionPredicates(final List<Predicate<EntityDescriptor>> exclusionPredicates) {
    throw new UnsupportedOperationException("Cannot configure 'exclusionPredicates' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setSignatureVerificationCertificate(final X509Certificate signatureVerificationCertificate) {
    throw new UnsupportedOperationException(
        "Cannot configure 'signatureVerificationCertificate' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setSignatureVerificationCertificates(final List<X509Certificate> signatureVerificationCertificates) {
    throw new UnsupportedOperationException(
        "Cannot configure 'signatureVerificationCertificates' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setKeepOnlySpAndIdps(final boolean keepOnlySpAndIdps) {
    throw new UnsupportedOperationException(
        "Cannot configure 'keepOnlySpAndIdps' for a CompositeMetadataResolver");
  }

  /**
   * It is not possible to set configuration for metadata for a {@code CompositeMetadataResolver}. This should be done
   * on each of the underlying resolvers.
   */
  @Override
  public void setPerformSchemaValidation(final boolean performSchemaValidation) {
    throw new UnsupportedOperationException(
        "Cannot configure 'performSchemaValidation' for a CompositeMetadataResolver");
  }

  /**
   * Assigns how long the aggregated metadata (returned via {@link #getMetadata()}) should be valid. If not assigned,
   * the provider will calculate the {@code validUntil} based on the lowest {@code validUntil} value from the underlying
   * providers.
   *
   * @param validity the validity
   */
  public void setValidity(final Duration validity) {
    this.checkSetterPreconditions();
    this.validity = validity;
  }

  /**
   * Assigns the {@code cacheDuration} to assign to the aggregated metadata (returned via {@link #getMetadata()}). If
   * not assigned the {@code cacheDuration} will be based on the lowest {@code cacheDuration} value from the underlying
   * providers.
   *
   * @param cacheDuration the cache duration
   */
  public void setCacheDuration(final Duration cacheDuration) {
    this.checkSetterPreconditions();
    this.cacheDuration = cacheDuration;
  }

  /**
   * OpenSAML:s CompositeMetadataResolver is buggy since the ID property can not be set (it's hidden), and when the
   * resolver is initialized an exception is thrown saying the ID must be set.
   */
  private static class CompositeMetadataResolverEx extends CompositeMetadataResolver {

    /**
     * Fixing what the OpenSAML developers missed. How did it pass the unit tests?
     */
    @Override
    public void setId(final @Nonnull String componentId) {
      super.setId(componentId);
    }

  }

}
