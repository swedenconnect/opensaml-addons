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

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.IDPSSODescriptor;
import org.opensaml.saml.saml2.metadata.SPSSODescriptor;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.w3c.dom.Element;
import se.swedenconnect.opensaml.OpenSAMLTestBase;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;

/**
 * Test cases for the {@code CompositeMetadataProvider} class.
 *
 * @author Martin Lindström (martin.lindstrom@litsec.se)
 */
public class CompositeMetadataProviderTest extends OpenSAMLTestBase {

  private static final String TEST_IDP = "https://idp.svelegtest.se/idp";
  private static final String TEST_SP = "https://eid.svelegtest.se/validation/testsp1";

  private static final Resource part1 = new ClassPathResource("/metadata/sveleg-fedtest-part1.xml");
  private static final Resource part2 = new ClassPathResource("/metadata/sveleg-fedtest-part2.xml");
  private static final Resource part3 = new ClassPathResource("/metadata/sveleg-fedtest-part3.xml");

  private static MetadataProvider entireMetadataProvider;

  /**
   * We use a simple StaticMetadataProvider to hold the entire metadata.
   *
   * @throws Exception for errors
   */
  @BeforeAll
  public static void setup() throws Exception {
    final Resource entireMetadata = new ClassPathResource("/metadata/sveleg-fedtest.xml");
    final Element entireMetadataDOM = XMLObjectProviderRegistrySupport.getParserPool()
        .parse(entireMetadata.getInputStream())
        .getDocumentElement();
    entireMetadataProvider = new StaticMetadataProvider(entireMetadataDOM);
    entireMetadataProvider.initialize();
  }

  /**
   * Closes the metadata provider used.
   */
  @AfterAll
  public static void tearDown() {
    if (entireMetadataProvider != null && entireMetadataProvider.isInitialized()) {
      entireMetadataProvider.close();
    }
  }

  /**
   * We split /metadata/sveleg-fedtest.xml into three parts and verify the the {@code CompositeMetadataProvider} can
   * access all metadata using three different underlying providers.
   *
   * @throws Exception for errors
   */
  @Test
  public void testCompositeBasic() throws Exception {

    // Setup the composite provider with three providers (for the three parts)
    //
    final CompositeMetadataProvider provider =
        new CompositeMetadataProvider("MetadataService", Arrays.asList(new FilesystemMetadataProvider(part1.getFile()),
            new FilesystemMetadataProvider(part2.getFile()), new FilesystemMetadataProvider(part3.getFile())));

    try {
      provider.initialize();

      EntityDescriptor ed = provider.getEntityDescriptor(TEST_IDP);
      Assertions.assertNotNull(ed, String.format("EntityDescriptor for '%s' was not found", TEST_IDP));

      ed = provider.getEntityDescriptor(TEST_SP);
      Assertions.assertNotNull(ed, String.format("EntityDescriptor for '%s' was not found", TEST_SP));

      ed = provider.getEntityDescriptor(TEST_IDP, IDPSSODescriptor.DEFAULT_ELEMENT_NAME);
      Assertions.assertNotNull(ed, String.format("IDPSSODescriptor for '%s' was not found", TEST_IDP));

      ed = provider.getEntityDescriptor(TEST_SP, SPSSODescriptor.DEFAULT_ELEMENT_NAME);
      Assertions.assertNotNull(ed, String.format("SPSSODescriptor for '%s' was not found", TEST_SP));

      final List<EntityDescriptor> idps = provider.getIdentityProviders();
      Assertions.assertEquals(2, idps.size(), "Expected 2 IdPs");

      final List<EntityDescriptor> sps = provider.getServiceProviders();
      Assertions.assertEquals(43, sps.size(), "Expected 43 SPs");

      final XMLObject xmlObject = provider.getMetadata();
      Assertions.assertNotNull(xmlObject, "Could not get metadata XMLObject from provider");
      Assertions.assertTrue(xmlObject instanceof EntitiesDescriptor, "Expected EntitiesDescriptor");

      // Make sure that no signature is there, and so on
      final EntitiesDescriptor metadata = (EntitiesDescriptor) xmlObject;
      Assertions.assertNull(metadata.getSignature(), "Expected no signature");
      Assertions.assertEquals(provider.getID(), metadata.getName());
      Assertions.assertNotNull("Expected ID to be assigned", metadata.getID());

      final Element xml = provider.getMetadataDOM();
      Assertions.assertNotNull(xml, "Could not get metadata DOM from provider");
    }
    finally {
      if (provider.isInitialized()) {
        provider.close();
      }
    }
  }

  /**
   * Tests that one provider without metadata does not break the composite provider.
   *
   * @throws Exception for errors
   */
  @Test
  public void testProviderWithoutMetadata() throws Exception {
    final HTTPMetadataProvider failingProvider = new HTTPMetadataProvider("http://localhost:1/metadata.xml", null);
    failingProvider.setFailFastInitialization(false);

    final CompositeMetadataProvider provider = new CompositeMetadataProvider("MetadataService",
        Arrays.asList(new FilesystemMetadataProvider(part1.getFile()), failingProvider,
            new FilesystemMetadataProvider(part2.getFile())));

    try {
      provider.initialize();
      Assertions.assertNull(failingProvider.getMetadata());

      final XMLObject xmlObject = provider.getMetadata();
      Assertions.assertNotNull(xmlObject, "Could not get metadata XMLObject from provider");
      Assertions.assertFalse(((EntitiesDescriptor) xmlObject).getEntityDescriptors().isEmpty());
    }
    finally {
      if (provider.isInitialized()) {
        provider.close();
      }
    }
  }

  /**
   * Tests getting the DOM of the entire metadata held by the provider.
   *
   * @throws Exception for errors
   */
  @Test
  public void testDOM() throws Exception {
    final CompositeMetadataProvider provider =
        new CompositeMetadataProvider("MetadataService", Arrays.asList(new FilesystemMetadataProvider(part1.getFile()),
            new FilesystemMetadataProvider(part2.getFile()), new FilesystemMetadataProvider(part3.getFile())));

    try {
      provider.initialize();
      final Element dom = provider.getMetadataDOM();
      final EntitiesDescriptor ed = (EntitiesDescriptor) XMLObjectSupport.getUnmarshaller(dom).unmarshall(dom);
      for (final EntityDescriptor e : ed.getEntityDescriptors()) {
        final EntityDescriptor e2 = provider.getEntityDescriptor(e.getEntityID());
        Assertions.assertNotNull(e2, String.format("EntityDescriptor for '%s' was not found", e.getEntityID()));
      }
    }
    finally {
      if (provider.isInitialized()) {
        provider.close();
      }
    }
  }

  @Test
  public void testValidUntil() throws Exception {

    final Instant shortestValidity = Instant.parse("2028-01-01T12:00:00.00Z");
    final Duration shortestCacheDuration = Duration.of(7, ChronoUnit.DAYS);

    final EntitiesDescriptor one = unmarshall(part1.getInputStream(), EntitiesDescriptor.class);
    one.setValidUntil(shortestValidity.plus(365, ChronoUnit.DAYS));
    one.setCacheDuration(shortestCacheDuration.plus(1, ChronoUnit.DAYS));

    final EntitiesDescriptor two = unmarshall(part2.getInputStream(), EntitiesDescriptor.class);
    two.setValidUntil(shortestValidity);
    two.setCacheDuration(shortestCacheDuration.plus(2, ChronoUnit.DAYS));

    final EntitiesDescriptor three = unmarshall(part3.getInputStream(), EntitiesDescriptor.class);
    three.setValidUntil(shortestValidity.plus(2 * 365, ChronoUnit.DAYS));
    three.setCacheDuration(shortestCacheDuration);

    final CompositeMetadataProvider provider = new CompositeMetadataProvider("MetadataService",
        Arrays.asList(
            new StaticMetadataProvider(one),
            new StaticMetadataProvider(two),
            new StaticMetadataProvider(three)));

    try {
      provider.initialize();

      final EntitiesDescriptor metadata = (EntitiesDescriptor) provider.getMetadata();
      Assertions.assertEquals(shortestValidity, metadata.getValidUntil());
      Assertions.assertEquals(shortestCacheDuration, metadata.getCacheDuration());
    }
    finally {
      if (provider.isInitialized()) {
        provider.close();
      }
    }

    final CompositeMetadataProvider provider2 = new CompositeMetadataProvider("MetadataService",
        Arrays.asList(
            new StaticMetadataProvider(one),
            new StaticMetadataProvider(two),
            new StaticMetadataProvider(three)));

    final Duration twoDays = Duration.of(2, ChronoUnit.DAYS);
    provider2.setValidity(twoDays);
    provider2.setCacheDuration(twoDays);

    try {
      provider2.initialize();
      final Instant now = Instant.now();

      final EntitiesDescriptor metadata = (EntitiesDescriptor) provider2.getMetadata();
      Assertions.assertTrue(metadata.getValidUntil().isBefore(now.plus(twoDays).plus(10, ChronoUnit.SECONDS)));
      Assertions.assertEquals(twoDays, metadata.getCacheDuration());
    }
    finally {
      if (provider2.isInitialized()) {
        provider2.close();
      }
    }
  }

  @Test
  void testUnsupportedSetters() {
    final CompositeMetadataProvider provider = new CompositeMetadataProvider("Composite", List.of());
    Assertions.assertThrows(UnsupportedOperationException.class,
        () -> provider.setSignatureVerificationCertificates(List.of()));
    Assertions.assertThrows(UnsupportedOperationException.class, () -> provider.setKeepOnlySpAndIdps(true));
  }

  @Test
  void testRebuildWhenValidityHasPassed() throws Exception {
    final CompositeMetadataProvider provider =
        new CompositeMetadataProvider("Composite", List.of(new FilesystemMetadataProvider(part1.getFile())));
    provider.setValidity(Duration.ofMillis(200));
    try {
      provider.initialize();
      final XMLObject metadata1 = provider.getMetadata();
      Thread.sleep(300);
      final EntitiesDescriptor metadata2 = (EntitiesDescriptor) provider.getMetadata();
      Assertions.assertNotSame(metadata1, metadata2);
      Assertions.assertTrue(metadata2.getValidUntil().isAfter(Instant.now()));
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testExpiredProviderFirst() throws Exception {
    final Instant nextWeek = Instant.now().plus(7, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    final CompositeMetadataProvider provider = new CompositeMetadataProvider("Composite", List.of(
        createStaticProvider(TEST_IDP, Instant.now().minus(1, ChronoUnit.DAYS)),
        createStaticProvider(TEST_SP, nextWeek)));
    try {
      provider.initialize();
      Assertions.assertEquals(nextWeek, ((EntitiesDescriptor) provider.getMetadata()).getValidUntil());
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testAllProvidersExpired() throws Exception {
    final Instant yesterday = Instant.now().minus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    final CompositeMetadataProvider provider = new CompositeMetadataProvider("Composite", List.of(
        createStaticProvider(TEST_IDP, yesterday.minus(1, ChronoUnit.DAYS)),
        createStaticProvider(TEST_SP, yesterday)));
    try {
      provider.initialize();
      final EntitiesDescriptor metadata = (EntitiesDescriptor) provider.getMetadata();
      Assertions.assertEquals(yesterday, metadata.getValidUntil());

      // The expired metadata should not be rebuilt on each call.
      Assertions.assertSame(metadata, provider.getMetadata());
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testRebuildWhenProviderLastUpdateChanges() throws Exception {
    final Instant start = Instant.now().minus(1, ChronoUnit.HOURS);
    final ControlledLastUpdateProvider underlying = new ControlledLastUpdateProvider(
        (EntitiesDescriptor) XMLObjectSupport.cloneXMLObject(entireMetadataProvider.getMetadata()), start);
    final CompositeMetadataProvider provider = new CompositeMetadataProvider("Composite", List.of(underlying));
    try {
      provider.initialize();
      final XMLObject metadata1 = provider.getMetadata();

      // The provider reports a new last update time that is still before the time when the composite was built,
      // as when a refresh started before the composite was built.
      underlying.lastUpdate = start.plus(1, ChronoUnit.MINUTES);
      Assertions.assertNotSame(metadata1, provider.getMetadata());
    }
    finally {
      provider.close();
    }
  }

  @Test
  void testEntityExpiresAfterCompositeWasBuilt() throws Exception {
    final EntitiesDescriptor entities =
        (EntitiesDescriptor) XMLObjectSupport.buildXMLObject(EntitiesDescriptor.DEFAULT_ELEMENT_NAME);
    final EntityDescriptor idp = XMLObjectSupport.cloneXMLObject(entireMetadataProvider.getEntityDescriptor(TEST_IDP));
    idp.setValidUntil(Instant.now().plusMillis(300));
    entities.getEntityDescriptors().add(idp);
    entities.getEntityDescriptors().add(
        XMLObjectSupport.cloneXMLObject(entireMetadataProvider.getEntityDescriptor(TEST_SP)));

    final CompositeMetadataProvider provider =
        new CompositeMetadataProvider("Composite", List.of(new StaticMetadataProvider(entities)));
    try {
      provider.initialize();
      Assertions.assertEquals(1, provider.getIdentityProviders().size());

      // The copied entity keeps its validUntil.
      Assertions.assertNotNull(((EntitiesDescriptor) provider.getMetadata()).getEntityDescriptors().stream()
          .filter(e -> TEST_IDP.equals(e.getEntityID())).findFirst().orElseThrow().getValidUntil());

      Thread.sleep(400);
      Assertions.assertTrue(provider.getIdentityProviders().isEmpty());
      Assertions.assertEquals(1, provider.getServiceProviders().size());
    }
    finally {
      provider.close();
    }
  }

  private static StaticMetadataProvider createStaticProvider(final String entityId, final Instant validUntil)
      throws Exception {
    final EntitiesDescriptor entities =
        (EntitiesDescriptor) XMLObjectSupport.buildXMLObject(EntitiesDescriptor.DEFAULT_ELEMENT_NAME);
    entities.setValidUntil(validUntil);
    entities.getEntityDescriptors().add(
        XMLObjectSupport.cloneXMLObject(entireMetadataProvider.getEntityDescriptor(entityId)));
    final StaticMetadataProvider provider = new StaticMetadataProvider(entities);
    provider.setRequireValidMetadata(false);
    return provider;
  }

  /**
   * A provider whose last update time is set by the test.
   */
  private static class ControlledLastUpdateProvider extends StaticMetadataProvider {

    Instant lastUpdate;

    ControlledLastUpdateProvider(final EntitiesDescriptor metadata, final Instant lastUpdate) throws Exception {
      super(metadata);
      this.lastUpdate = lastUpdate;
    }

    @Override
    public Instant getLastUpdate() {
      return this.lastUpdate;
    }
  }

}
