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
package se.swedenconnect.opensaml.saml2.request;

import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.component.UninitializedComponentException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.saml2.metadata.HolderOfKeyMetadataSupport;
import se.swedenconnect.opensaml.saml2.metadata.build.AssertionConsumerServiceBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.EntityDescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.IDPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SingleSignOnServiceBuilder;
import se.swedenconnect.opensaml.saml2.request.AuthnRequestGeneratorContext.HokRequirement;

import java.util.Map;

/**
 * Test cases for {@link DefaultAuthnRequestGenerator}.
 *
 * @author Martin Lindström
 */
class DefaultAuthnRequestGeneratorTest extends OpenSAMLTestBase {

  private static final String SP_ENTITY_ID = "https://sp.example.com";
  private static final String SP_ACS = "https://sp.example.com/acs";
  private static final String IDP_SSO = "https://idp.example.com/sso";
  private static final String IDP_HOK_SSO = "https://idp.example.com/hok/sso";

  private static final AuthnRequestGeneratorContext IF_AVAILABLE_CONTEXT = new AuthnRequestGeneratorContext() {
    @Override
    public HokRequirement getHokRequirement() {
      return HokRequirement.IF_AVAILABLE;
    }
  };

  @Test
  void testHokIfAvailableSpWithoutHokEndpoint() throws Exception {
    final EntityDescriptor spMetadata = EntityDescriptorBuilder.builder()
        .entityID(SP_ENTITY_ID)
        .ssoDescriptor(SPSSODescriptorBuilder.builder()
            .assertionConsumerServices(
                AssertionConsumerServiceBuilder.builder().postBinding().location(SP_ACS).index(0).build())
            .build())
        .build();

    final EntityDescriptor idpMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .singleSignOnServices(
                SingleSignOnServiceBuilder.builder().hokRedirectBinding().location(IDP_HOK_SSO).build(),
                SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO).build())
            .build())
        .build();

    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(spMetadata, null, Mockito.mock(MetadataResolver.class));
    generator.initialize();

    final RequestHttpObject<AuthnRequest> request =
        generator.generateAuthnRequest(idpMetadata, null, IF_AVAILABLE_CONTEXT);
    Assertions.assertEquals(IDP_SSO, request.getRequest().getDestination());
    Assertions.assertEquals(SP_ACS, request.getRequest().getAssertionConsumerServiceURL());
  }

  @Test
  void testHokIfAvailableUnsupportedBinding() throws Exception {
    final EntityDescriptor spMetadata = EntityDescriptorBuilder.builder()
        .entityID(SP_ENTITY_ID)
        .ssoDescriptor(SPSSODescriptorBuilder.builder()
            .assertionConsumerServices(
                AssertionConsumerServiceBuilder.builder().postBinding().location(SP_ACS).index(0).build(),
                AssertionConsumerServiceBuilder.builder().hokPostBinding().location(SP_ACS + "/hok").index(1).build())
            .build())
        .build();

    final EntityDescriptor idpMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .singleSignOnServices(
                SingleSignOnServiceBuilder.builder()
                    .binding(HolderOfKeyMetadataSupport.HOK_WEBSSO_PROFILE_URI)
                    .protocolBinding(SAMLConstants.SAML2_ARTIFACT_BINDING_URI)
                    .location(IDP_HOK_SSO)
                    .build(),
                SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO).build())
            .build())
        .build();

    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(spMetadata, null, Mockito.mock(MetadataResolver.class));
    generator.initialize();

    final RequestHttpObject<AuthnRequest> request =
        generator.generateAuthnRequest(idpMetadata, null, IF_AVAILABLE_CONTEXT);
    Assertions.assertEquals(IDP_SSO, request.getRequest().getDestination());
  }

  @Test
  void testSpMetadataOnlyResolvedAtInitialization() throws Exception {
    final EntityDescriptor spMetadata = createSpMetadata();
    final MetadataResolver resolver = Mockito.mock(MetadataResolver.class);
    Mockito.when(resolver.resolveSingle(ArgumentMatchers.any())).thenReturn(spMetadata).thenReturn(null);

    final DefaultAuthnRequestGenerator generator = new DefaultAuthnRequestGenerator(SP_ENTITY_ID, null, resolver);
    generator.initialize();

    // The resolver no longer finds the SP metadata, but the metadata saved at initialization is used.
    final RequestHttpObject<AuthnRequest> request =
        generator.generateAuthnRequest(createIdpMetadata(), null, null);
    Assertions.assertEquals(SP_ACS, request.getRequest().getAssertionConsumerServiceURL());
  }

  @Test
  void testSpMetadataWithoutSaml2Descriptor() {
    final EntityDescriptor spMetadata = EntityDescriptorBuilder.builder().entityID(SP_ENTITY_ID).build();
    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(spMetadata, null, Mockito.mock(MetadataResolver.class));
    Assertions.assertThrows(ComponentInitializationException.class, generator::initialize);
  }

  @Test
  void testNotInitialized() {
    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(createSpMetadata(), null, Mockito.mock(MetadataResolver.class));
    Assertions.assertThrows(UninitializedComponentException.class,
        () -> generator.generateAuthnRequest(createIdpMetadata(), null, null));
  }

  @Test
  void testUnknownIdp() throws Exception {
    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(createSpMetadata(), null, Mockito.mock(MetadataResolver.class));
    generator.initialize();

    final RequestGenerationException e = Assertions.assertThrows(RequestGenerationException.class,
        () -> generator.generateAuthnRequest("https://unknown.example.com", null, null));
    Assertions.assertTrue(e.getMessage().contains("https://unknown.example.com"));
  }

  @Test
  void testRequestParametersForEndpointWithQuery() throws Exception {
    final EntityDescriptor idpMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .singleSignOnServices(
                SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO + "?foo&a=1&a=2").build())
            .build())
        .build();

    final DefaultAuthnRequestGenerator generator =
        new DefaultAuthnRequestGenerator(createSpMetadata(), null, Mockito.mock(MetadataResolver.class));
    generator.initialize();

    final Map<String, String> parameters =
        generator.generateAuthnRequest(idpMetadata, null, null).getRequestParameters();
    Assertions.assertEquals("", parameters.get("foo"));
    Assertions.assertEquals("1", parameters.get("a"));
    Assertions.assertNotNull(parameters.get("SAMLRequest"));
  }

  private static EntityDescriptor createSpMetadata() {
    return EntityDescriptorBuilder.builder()
        .entityID(SP_ENTITY_ID)
        .ssoDescriptor(SPSSODescriptorBuilder.builder()
            .assertionConsumerServices(
                AssertionConsumerServiceBuilder.builder().postBinding().location(SP_ACS).index(0).build())
            .build())
        .build();
  }

  private static EntityDescriptor createIdpMetadata() {
    return EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .singleSignOnServices(SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO).build())
            .build())
        .build();
  }

}
