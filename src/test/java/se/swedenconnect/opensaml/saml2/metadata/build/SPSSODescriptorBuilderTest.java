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
package se.swedenconnect.opensaml.saml2.metadata.build;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.ext.saml2alg.SigningMethod;
import org.opensaml.saml.saml2.metadata.AttributeConsumingService;
import org.opensaml.saml.saml2.metadata.Extensions;
import org.opensaml.saml.saml2.metadata.RequestedAttribute;
import org.opensaml.saml.saml2.metadata.SPSSODescriptor;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import se.swedenconnect.opensaml.OpenSAMLTestBase;

import java.util.List;

/**
 * Test cases for {@link SPSSODescriptorBuilder} and {@link AttributeConsumingServiceBuilder}.
 *
 * @author Martin Lindström
 */
class SPSSODescriptorBuilderTest extends OpenSAMLTestBase {

  @Test
  void testClearLists() {
    final AttributeConsumingService service = AttributeConsumingServiceBuilder.builder()
        .requestedAttributes((List<RequestedAttribute>) null)
        .index(0)
        .build();
    Assertions.assertTrue(service.getRequestedAttributes().isEmpty());

    final SPSSODescriptor descriptor = SPSSODescriptorBuilder.builder()
        .attributeConsumingServices((List<AttributeConsumingService>) null)
        .wantAssertionsSigned(true)
        .build();
    Assertions.assertTrue(descriptor.getAttributeConsumingServices().isEmpty());
  }

  @Test
  void testExtensionsCanBeReused() {
    final SigningMethod signingMethod =
        (SigningMethod) XMLObjectSupport.buildXMLObject(SigningMethod.DEFAULT_ELEMENT_NAME);
    signingMethod.setAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
    final Extensions extensions = ExtensionsBuilder.builder().extensions(signingMethod).build();

    final SPSSODescriptor sp1 = SPSSODescriptorBuilder.builder().extensions(extensions).build();
    final SPSSODescriptor sp2 = SPSSODescriptorBuilder.builder().extensions(extensions).build();
    Assertions.assertNotSame(extensions, sp1.getExtensions());
    Assertions.assertEquals(1, sp2.getExtensions().getUnknownXMLObjects().size());
  }

}
