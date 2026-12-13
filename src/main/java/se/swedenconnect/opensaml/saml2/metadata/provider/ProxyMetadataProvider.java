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
import net.shibboleth.shared.primitive.AnnotationsSupport;
import org.apache.commons.lang3.Validate;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.filter.MetadataFilter;
import org.opensaml.saml.metadata.resolver.filter.MetadataFilterChain;
import org.opensaml.saml.metadata.resolver.impl.AbstractMetadataResolver;

import java.util.ArrayList;
import java.util.List;

/**
 * A metadata provider that is constructed by assigning an OpenSAML {@link MetadataResolver} instance.
 * <p>
 * If the resolver already has a metadata filter installed, this filter is run before the filters of the provider.
 * </p>
 * <p>
 * The provider is intended for batch resolvers, for example a {@code FilesystemMetadataResolver}. With a dynamic
 * resolver, which fetches one entity at a time, {@link #getMetadata()}, {@link #getMetadataDOM()} and the
 * {@code iterator}, {@code getIdentityProviders} and {@code getServiceProviders} methods only see the entity that was
 * fetched last. Only {@code getEntityDescriptor} can be relied upon. Use {@link MDQMetadataProvider} for MDQ.
 * </p>
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class ProxyMetadataProvider extends AbstractMetadataProvider {

  /** The metadata resolver that we wrap in this class. */
  private final AbstractMetadataResolver metadataResolver;

  /**
   * Constructor assigning the OpenSAML metadata resolver that this instance should proxy.
   * <p>
   * The supplied instance must extend the {@link AbstractMetadataResolver} class.
   * </p>
   *
   * @param metadataResolver the metadata resolver to proxy
   */
  public ProxyMetadataProvider(final MetadataResolver metadataResolver) {
    Validate.notNull(metadataResolver, "metadataResolver must not be null");
    Validate.isTrue(metadataResolver instanceof AbstractMetadataResolver,
        "Supplied metadata resolver must extend AbstractMetadataResolver");
    this.metadataResolver = (AbstractMetadataResolver) metadataResolver;
  }

  /** {@inheritDoc} */
  @Override
  public String getID() {
    return this.metadataResolver.getId();
  }

  /** {@inheritDoc} */
  @Override
  public MetadataResolver getMetadataResolver() {
    return this.metadataResolver;
  }

  /** {@inheritDoc} */
  @Override
  protected void createMetadataResolver(
      final boolean requireValidMetadata, final boolean failFastInitialization, final MetadataFilter filter) {
    this.checkSetterPreconditions();

    this.metadataResolver.setRequireValidMetadata(requireValidMetadata);
    this.metadataResolver.setFailFastInitialization(failFastInitialization);
    final MetadataFilter installedFilter = this.metadataResolver.getMetadataFilter();
    if (installedFilter == null) {
      this.metadataResolver.setMetadataFilter(filter);
    }
    else {
      // The filter installed in the resolver is put first, so that the provider's own filters, which end with the
      // filter that saves the metadata, only see metadata that the installed filter has accepted.
      final List<MetadataFilter> chain = new ArrayList<>();
      if (installedFilter instanceof MetadataFilterChain) {
        chain.addAll(((MetadataFilterChain) installedFilter).getFilters());
      }
      else {
        chain.add(installedFilter);
      }
      if (filter instanceof MetadataFilterChain) {
        chain.addAll(((MetadataFilterChain) filter).getFilters());
      }
      else {
        chain.add(filter);
      }
      final MetadataFilterChain newFilter = new MetadataFilterChain();
      newFilter.setFilters(chain);
      this.metadataResolver.setMetadataFilter(newFilter);
    }
  }

  /** {@inheritDoc} */
  @Override
  protected void initializeMetadataResolver() throws ComponentInitializationException {
    this.metadataResolver.initialize();
  }

  /** {@inheritDoc} */
  @Override
  protected void destroyMetadataResolver() {
    AnnotationsSupport.callOnTeardownAnnotations(this.metadataResolver);
  }

}
