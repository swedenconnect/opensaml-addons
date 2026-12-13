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

import java.time.Instant;
import java.util.List;

import javax.xml.namespace.QName;

import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.w3c.dom.Element;

import net.shibboleth.shared.component.InitializableComponent;
import net.shibboleth.shared.resolver.ResolverException;

/**
 * An interface that offers methods that operate on one or several metadata sources.
 * <p>
 * A {@code MetadataProvider} instance encapsulates OpenSAML:s {@link MetadataResolver} and adds easy to use methods and
 * configuration.
 * </p>
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public interface MetadataProvider extends InitializableComponent, AutoCloseable {

  /**
   * Returns the identifier for the provider.
   *
   * @return the identifier
   */
  String getID();

  /**
   * Returns the XML element making up the metadata for the federation. This element is either an
   * {@link EntityDescriptor} or an {@link EntitiesDescriptor}.
   * <p>
   * The element is returned as it is, which means that it may contain entities that are no longer valid.
   * </p>
   *
   * @return an XML element
   * @throws ResolverException for metadata resolving errors
   */
  XMLObject getMetadata() throws ResolverException;

  /**
   * Returns the DOM element making up the metadata for the federation.
   * <p>
   * The element is returned as it is, which means that it may contain entities that are no longer valid.
   * </p>
   *
   * @return a DOM element
   * @throws MarshallingException for XML marshalling errors
   */
  Element getMetadataDOM() throws MarshallingException;

  /**
   * Returns the time the currently available metadata was last updated.
   *
   * @return time when the currently metadata was last updated, or null if no metadata has been successfully loaded
   */
  Instant getLastUpdate();

  /**
   * Refresh the metadata handled by the provider.
   * <p>
   * An implementation that does not support refresh should implement this operation as a no-op. Implementations that do
   * support refresh of metadata should typically be either {@code synchronized} or make use other locking mechanisms to
   * protect against concurrent access.
   * </p>
   *
   * @throws ResolverException if the refresh operation was unsuccessful
   */
  void refresh() throws ResolverException;

  /**
   * Returns an iterator for all entity descriptors held by the provider. If the provider requires valid metadata,
   * entity descriptors that are no longer valid, or whose parent is no longer valid, are left out.
   *
   * @return an iterator for all entity descriptors
   */
  Iterable<EntityDescriptor> iterator();

  /**
   * Returns an iterator for all entity descriptors having the given role. If the provider requires valid metadata,
   * entity descriptors that are no longer valid, or whose parent is no longer valid, are left out.
   * <p>
   * To list all IdP:s and SP:s do:
   * </p>
   *
   * <pre>
   * {@code
   * idps = provider.iterator(IDPSSODescriptor.DEFAULT_ELEMENT_NAME);
   * sps = provider.iterator(SPSSODescriptor.DEFAULT_ELEMENT_NAME);
   * }
   * </pre>
   *
   * @param role role descriptor
   * @return an iterator for all matching entity descriptors
   * @see #getIdentityProviders()
   * @see #getServiceProviders()
   */
  Iterable<EntityDescriptor> iterator(final QName role);

  /**
   * Returns the entity descriptor identified by the given entityID.
   *
   * @param entityID the unique entityID for the entry
   * @return an entity descriptor or null if no entry is found
   * @throws ResolverException for underlying metadata errors
   */
  EntityDescriptor getEntityDescriptor(final String entityID) throws ResolverException;

  /**
   * Returns the entity descriptor identified by the given entityID and given role.
   *
   * @param entityID the entity ID
   * @param role the role descriptor
   * @return an entity descriptor or null if no matching entry is found
   * @throws ResolverException for underlying metadata errors
   */
  EntityDescriptor getEntityDescriptor(final String entityID, final QName role) throws ResolverException;

  /**
   * Utility method that returns a list of entity descriptors for Identity Providers found in the metadata.
   *
   * @return a list of entity descriptors
   * @throws ResolverException for metadata errors
   */
  List<EntityDescriptor> getIdentityProviders() throws ResolverException;

  /**
   * Utility method that returns a list of entity descriptors for Service Providers found in the metadata.
   *
   * @return a list of entity descriptors
   * @throws ResolverException for metadata errors
   */
  List<EntityDescriptor> getServiceProviders() throws ResolverException;

  /**
   * Returns the underlying OpenSAML metadata resolver.
   *
   * @return OpenSAML metadata resolver
   */
  MetadataResolver getMetadataResolver();

  /**
   * Closes the provider and releases its resources, for example refresh timers and HTTP clients. Calling this method
   * on an already closed provider has no effect.
   */
  @Override
  void close();

  /**
   * Tells whether the provider has been closed.
   *
   * @return {@code true} if the provider has been closed, and {@code false} otherwise
   */
  boolean isClosed();

}
