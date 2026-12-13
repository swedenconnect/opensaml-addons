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
package se.swedenconnect.opensaml.saml2.assertion.validation;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.assertion.ValidationContext;
import org.opensaml.saml.common.assertion.ValidationResult;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.common.validation.CoreValidatorParameters;
import se.swedenconnect.opensaml.saml2.core.build.AuthnRequestBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.EntityDescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.IDPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SingleSignOnServiceBuilder;

import java.util.Map;

/**
 * Test cases for {@link AssertionValidator}.
 *
 * @author Martin Lindström
 */
class AssertionValidatorTest extends OpenSAMLTestBase {

  private static final String IDP_HOK_SSO = "https://idp.example.com/hok/sso";

  @Test
  void testHokCheckIdpWithoutSaml2Descriptor() {
    final EntityDescriptor idpMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .build();

    final ValidationContext context = new ValidationContext(Map.of(
        CoreValidatorParameters.RECEIVE_URL, "https://sp.example.com/acs",
        CoreValidatorParameters.AUTHN_REQUEST, createAuthnRequest(),
        CoreValidatorParameters.IDP_METADATA, idpMetadata));

    Assertions.assertEquals(ValidationResult.INVALID,
        createValidator().validateHolderOfKeyRequirement(createAssertion(), context));
  }

  @Test
  void testHokCheckSpWithoutSaml2Descriptor() {
    final EntityDescriptor idpMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .singleSignOnServices(
                SingleSignOnServiceBuilder.builder().hokRedirectBinding().location(IDP_HOK_SSO).build())
            .build())
        .build();
    final EntityDescriptor spMetadata = EntityDescriptorBuilder.builder()
        .entityID("https://sp.example.com")
        .build();

    final ValidationContext context = new ValidationContext(Map.of(
        CoreValidatorParameters.RECEIVE_URL, "https://sp.example.com/acs",
        CoreValidatorParameters.AUTHN_REQUEST, createAuthnRequest(),
        CoreValidatorParameters.IDP_METADATA, idpMetadata,
        CoreValidatorParameters.SP_METADATA, spMetadata));

    Assertions.assertEquals(ValidationResult.INVALID,
        createValidator().validateHolderOfKeyRequirement(createAssertion(), context));
  }

  private static AssertionValidator createValidator() {
    return new AssertionValidator(null, null, null, null, null);
  }

  private static AuthnRequest createAuthnRequest() {
    return AuthnRequestBuilder.builder().id("_id").destination(IDP_HOK_SSO).build();
  }

  private static Assertion createAssertion() {
    final Assertion assertion = (Assertion) XMLObjectSupport.buildXMLObject(Assertion.DEFAULT_ELEMENT_NAME);
    assertion.setID("_assertion");
    return assertion;
  }

}
