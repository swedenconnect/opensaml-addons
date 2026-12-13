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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.w3c.dom.Element;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Test cases for the {@code StaticMetadataProvider}.
 * <p>
 * See {@link BaseMetadataProviderTest} for test cases.
 * </p>
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class StaticMetadataProviderTest extends BaseMetadataProviderTest {

  /** {@inheritDoc}  */
  @Override
  protected AbstractMetadataProvider createMetadataProvider(final Resource resource) throws Exception {
    final XMLObject object = XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(), resource.getInputStream());
    Element dom = object.getDOM();
    if (dom == null) {
      dom = XMLObjectSupport.marshall(object);
    }
    return new StaticMetadataProvider(dom);
  }

  @Test
  void testExpiredEntityLeftOutOfListings() throws Exception {
    final String idp = "https://idp.svelegtest.se/idp";
    final StaticMetadataProvider provider = new StaticMetadataProvider(createMetadataWithExpiredEntity(idp));
    try {
      provider.initialize();
      Assertions.assertNull(provider.getEntityDescriptor(idp));
      Assertions.assertTrue(provider.getIdentityProviders().stream().noneMatch(e -> idp.equals(e.getEntityID())));

      // The metadata document is returned as it is.
      Assertions.assertTrue(((EntitiesDescriptor) provider.getMetadata()).getEntityDescriptors().stream()
          .anyMatch(e -> idp.equals(e.getEntityID())));
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testExpiredEntityListedWhenValidMetadataNotRequired() throws Exception {
    final String idp = "https://idp.svelegtest.se/idp";
    final StaticMetadataProvider provider = new StaticMetadataProvider(createMetadataWithExpiredEntity(idp));
    provider.setRequireValidMetadata(false);
    try {
      provider.initialize();
      Assertions.assertTrue(provider.getIdentityProviders().stream().anyMatch(e -> idp.equals(e.getEntityID())));
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testRoleFilterSingleEntityDescriptor() throws Exception {
    final EntitiesDescriptor metadata = (EntitiesDescriptor) XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(),
        new ClassPathResource("/metadata/sveleg-fedtest.xml").getInputStream());

    final String sp = "https://eid.svelegtest.se/validation/testsp1";
    final EntityDescriptor spDescriptor = XMLObjectSupport.cloneXMLObject(metadata.getEntityDescriptors().stream()
        .filter(e -> sp.equals(e.getEntityID()))
        .findFirst()
        .orElseThrow());

    final StaticMetadataProvider provider = new StaticMetadataProvider(spDescriptor);
    try {
      provider.initialize();
      Assertions.assertTrue(provider.getIdentityProviders().isEmpty());
      Assertions.assertEquals(1, provider.getServiceProviders().size());

      int count = 0;
      for (final EntityDescriptor ignored : provider.iterator()) {
        count++;
      }
      Assertions.assertEquals(1, count);
    }
    finally {
      provider.close();
    }
  }

  private static EntitiesDescriptor createMetadataWithExpiredEntity(final String entityId) throws Exception {
    final EntitiesDescriptor metadata = (EntitiesDescriptor) XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(),
        new ClassPathResource("/metadata/sveleg-fedtest.xml").getInputStream());
    metadata.setSignature(null);
    final EntityDescriptor ed = metadata.getEntityDescriptors().stream()
        .filter(e -> entityId.equals(e.getEntityID()))
        .findFirst()
        .orElseThrow();
    ed.setValidUntil(Instant.now().minus(1, ChronoUnit.DAYS));
    return metadata;
  }

}
