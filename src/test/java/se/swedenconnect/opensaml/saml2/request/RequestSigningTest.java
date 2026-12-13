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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.ext.saml2alg.SigningMethod;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.Extensions;
import org.opensaml.security.x509.X509Credential;
import org.opensaml.xmlsec.SignatureSigningConfiguration;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.impl.BasicSignatureSigningConfiguration;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureException;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.saml2.core.build.AuthnRequestBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.EntityDescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.IDPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SingleSignOnServiceBuilder;

import java.io.FileInputStream;
import java.time.Instant;
import java.util.List;

/**
 * Test cases for signing requests using {@link RedirectRequestHttpObject} and {@link PostRequestHttpObject}.
 *
 * @author Martin Lindström
 */
class RequestSigningTest extends OpenSAMLTestBase {

  private static final String IDP_SSO = "https://idp.example.com/sso";

  private static X509Credential credential;

  @BeforeAll
  static void setup() throws Exception {
    credential = loadKeyStoreCredential(
        new FileInputStream("src/test/resources/credentials/litsec_sign.jks"), "secret", "litsec_ab", "secret");
  }

  @Test
  void testSigned() throws Exception {
    final EntityDescriptor idp = createIdpMetadata(null, null);

    final RedirectRequestHttpObject<AuthnRequest> redirect =
        new RedirectRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, null);
    Assertions.assertTrue(redirect.getSendUrl().contains("Signature="));

    final PostRequestHttpObject<AuthnRequest> post =
        new PostRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, null);
    Assertions.assertNotNull(post.getRequest().getSignature());
  }

  @Test
  void testIdpListsUnusableAlgorithms() throws Exception {
    // The IdP only lists an ECDSA algorithm, and our key is an RSA key. The request should be signed using an
    // algorithm from our own configuration.
    final EntityDescriptor idp = createIdpMetadata(null, SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256);

    final RedirectRequestHttpObject<AuthnRequest> redirect =
        new RedirectRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, null);
    Assertions.assertTrue(redirect.getSendUrl().contains("Signature="));

    final PostRequestHttpObject<AuthnRequest> post =
        new PostRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, null);
    Assertions.assertNotNull(post.getRequest().getSignature());
  }

  @Test
  void testNoUsableAlgorithmIdpWantsSigned() {
    final EntityDescriptor idp = createIdpMetadata(Boolean.TRUE, null);

    Assertions.assertThrows(SignatureException.class,
        () -> new RedirectRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, ecdsaOnlyConfig()));
    Assertions.assertThrows(SignatureException.class,
        () -> new PostRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, ecdsaOnlyConfig()));
  }

  @Test
  void testNoUsableAlgorithmIdpDoesNotWantSigned() throws Exception {
    final EntityDescriptor idp = createIdpMetadata(null, null);

    final RedirectRequestHttpObject<AuthnRequest> redirect =
        new RedirectRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, ecdsaOnlyConfig());
    Assertions.assertFalse(redirect.getSendUrl().contains("Signature="));

    final PostRequestHttpObject<AuthnRequest> post =
        new PostRequestHttpObject<>(createRequest(), null, credential, IDP_SSO, idp, ecdsaOnlyConfig());
    Assertions.assertNull(post.getRequest().getSignature());
  }

  /**
   * A signing configuration that only allows ECDSA, which cannot be used with our RSA key.
   */
  private static SignatureSigningConfiguration ecdsaOnlyConfig() {
    final BasicSignatureSigningConfiguration config =
        DefaultSecurityConfigurationBootstrap.buildDefaultSignatureSigningConfiguration();
    config.setSignatureAlgorithms(List.of(SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256));
    return config;
  }

  private static AuthnRequest createRequest() {
    return AuthnRequestBuilder.builder()
        .id("_request")
        .issueInstant(Instant.now())
        .issuer("https://sp.example.com")
        .destination(IDP_SSO)
        .build();
  }

  private static EntityDescriptor createIdpMetadata(final Boolean wantAuthnRequestsSigned,
      final String signingMethod) {
    Extensions extensions = null;
    if (signingMethod != null) {
      extensions = (Extensions) XMLObjectSupport.buildXMLObject(Extensions.DEFAULT_ELEMENT_NAME);
      final SigningMethod sm = (SigningMethod) XMLObjectSupport.buildXMLObject(SigningMethod.DEFAULT_ELEMENT_NAME);
      sm.setAlgorithm(signingMethod);
      extensions.getUnknownXMLObjects().add(sm);
    }
    return EntityDescriptorBuilder.builder()
        .entityID("https://idp.example.com")
        .extensions(extensions)
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .wantAuthnRequestsSigned(wantAuthnRequestsSigned)
            .singleSignOnServices(SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO).build())
            .build())
        .build();
  }

}
