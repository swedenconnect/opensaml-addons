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
package se.swedenconnect.opensaml.saml2.metadata;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.xmlsec.signature.support.SignatureException;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.saml2.metadata.build.EntityDescriptorBuilder;

/**
 * Test cases for {@link EntityDescriptorContainer}.
 *
 * @author Martin Lindström
 */
class EntityDescriptorContainerTest extends OpenSAMLTestBase {

  @Test
  void testSignWithoutCredentials() throws Exception {
    final EntityDescriptor descriptor = EntityDescriptorBuilder.builder().entityID("https://sp.example.com").build();
    final EntityDescriptorContainer container = new EntityDescriptorContainer(descriptor, null);

    final SignatureException e = Assertions.assertThrows(SignatureException.class, container::sign);
    Assertions.assertTrue(e.getMessage().contains("No signing credential"));

    // Updating without signing still works.
    Assertions.assertNotNull(container.update(true).getValidUntil());
  }

}
