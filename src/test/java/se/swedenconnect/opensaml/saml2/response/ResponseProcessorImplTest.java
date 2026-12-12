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
package se.swedenconnect.opensaml.saml2.response;

import net.shibboleth.shared.resolver.CriteriaSet;
import net.shibboleth.shared.xml.SerializeSupport;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.opensaml.core.criterion.EntityIdCriterion;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.assertion.ValidationContext;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.saml2.assertion.SAML2AssertionValidationParameters;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.x509.X509Credential;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.common.validation.CoreValidatorParameters;
import se.swedenconnect.opensaml.saml2.core.build.AuthnRequestBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.AssertionConsumerServiceBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.EntityDescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.IDPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.KeyDescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SPSSODescriptorBuilder;
import se.swedenconnect.opensaml.saml2.metadata.build.SingleSignOnServiceBuilder;
import se.swedenconnect.opensaml.saml2.response.replay.InMemoryReplayChecker;
import se.swedenconnect.opensaml.saml2.response.validation.ResponseValidationException;
import se.swedenconnect.opensaml.saml2.response.validation.ResponseValidationSettings;
import se.swedenconnect.opensaml.xmlsec.signature.support.SAMLObjectSigner;

import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Test cases for {@link ResponseProcessorImpl}.
 *
 * @author Martin Lindström
 */
class ResponseProcessorImplTest extends OpenSAMLTestBase {

  private static final String SP_ENTITY_ID = "https://sp.example.com";
  private static final String SP_ACS = "https://sp.example.com/acs";
  private static final String IDP_ENTITY_ID = "https://idp.example.com";
  private static final String IDP_SSO = "https://idp.example.com/sso";
  private static final String REQUEST_ID = "_request-id";

  private static X509Credential idpCredential;
  private static EntityDescriptor idpMetadata;
  private static EntityDescriptor spMetadata;
  private static AuthnRequest authnRequest;

  @BeforeAll
  static void setup() throws Exception {
    idpCredential = loadKeyStoreCredential(
        new FileInputStream("src/test/resources/credentials/litsec_sign.jks"), "secret", "litsec_ab", "secret");

    idpMetadata = EntityDescriptorBuilder.builder()
        .entityID(IDP_ENTITY_ID)
        .ssoDescriptor(IDPSSODescriptorBuilder.builder()
            .keyDescriptors(KeyDescriptorBuilder.builder()
                .use(UsageType.SIGNING)
                .certificate(idpCredential.getEntityCertificate())
                .build())
            .singleSignOnServices(SingleSignOnServiceBuilder.builder().redirectBinding().location(IDP_SSO).build())
            .build())
        .build();

    spMetadata = EntityDescriptorBuilder.builder()
        .entityID(SP_ENTITY_ID)
        .ssoDescriptor(SPSSODescriptorBuilder.builder()
            .assertionConsumerServices(
                AssertionConsumerServiceBuilder.builder().postBinding().location(SP_ACS).index(0).build())
            .build())
        .build();

    authnRequest = AuthnRequestBuilder.builder()
        .id(REQUEST_ID)
        .issueInstant(Instant.now())
        .issuer(SP_ENTITY_ID)
        .destination(IDP_SSO)
        .assertionConsumerServiceURL(SP_ACS)
        .build();
  }

  @Test
  void testDecodeNotResponse() {
    final String xml = "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
        + "ID=\"_abc\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>";
    final String encoded = Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));

    final ResponseProcessorImpl processor = new ResponseProcessorImpl();
    Assertions.assertThrows(ResponseProcessingException.class, () -> processor.decodeResponse(encoded));
  }

  @Test
  void testValidAssertion() throws Exception {
    Assertions.assertNotNull(this.createProcessor(true).processSamlResponse(
        this.createResponse(a -> {
        }), null, new TestInput(), null));
    Assertions.assertNotNull(this.createProcessor(false).processSamlResponse(
        this.createResponse(a -> {
        }), null, new TestInput(), null));
  }

  @Test
  void testNoSubjectConfirmation() throws Exception {
    final Consumer<Assertion> modifier = a -> a.getSubject().getSubjectConfirmations().clear();

    final ResponseValidationException e = Assertions.assertThrows(ResponseValidationException.class,
        () -> this.createProcessor(true)
            .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().contains("no confirmed bearer or holder-of-key SubjectConfirmation"), e.getMessage());
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testNoAudienceRestriction() throws Exception {
    final Consumer<Assertion> modifier = a -> a.getConditions().getAudienceRestrictions().clear();

    final ResponseValidationException e = Assertions.assertThrows(ResponseValidationException.class,
        () -> this.createProcessor(true)
            .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().contains("no AudienceRestriction"), e.getMessage());
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testNoConditions() throws Exception {
    final Consumer<Assertion> modifier = a -> a.setConditions(null);

    final ResponseValidationException e = Assertions.assertThrows(ResponseValidationException.class,
        () -> this.createProcessor(true)
            .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().contains("no AudienceRestriction"), e.getMessage());
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testNoAuthnStatement() throws Exception {
    final Consumer<Assertion> modifier = a -> a.getAuthnStatements().clear();

    final ResponseValidationException e = Assertions.assertThrows(ResponseValidationException.class,
        () -> this.createProcessor(true)
            .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().contains("no AuthnStatement"), e.getMessage());
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testNoNotOnOrAfterInSubjectConfirmationData() throws Exception {
    final Consumer<Assertion> modifier =
        a -> a.getSubject().getSubjectConfirmations().get(0).getSubjectConfirmationData().setNotOnOrAfter(null);

    final ResponseValidationException e = Assertions.assertThrows(ResponseValidationException.class,
        () -> this.createProcessor(true)
            .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().contains("NotOnOrAfter"), e.getMessage());
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testRecipientIsEntityID() throws Exception {
    final Consumer<Assertion> modifier =
        a -> a.getSubject().getSubjectConfirmations().get(0).getSubjectConfirmationData().setRecipient(SP_ENTITY_ID);

    // The SP entityID is accepted as Recipient also in strict mode (for compatibility).
    Assertions.assertNotNull(this.createProcessor(true)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testAssertionReplay() throws Exception {
    final String assertionId = "_" + UUID.randomUUID();
    final Consumer<Assertion> modifier = a -> a.setID(assertionId);

    final ResponseProcessorImpl strictProcessor = this.createProcessor(true);
    strictProcessor.processSamlResponse(this.createResponse(modifier), null, new TestInput(), null);
    final ResponseProcessingException e = Assertions.assertThrows(ResponseProcessingException.class,
        () -> strictProcessor.processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
    Assertions.assertTrue(e.getMessage().startsWith("Message replay"));

    final ResponseProcessorImpl processor = this.createProcessor(false);
    processor.processSamlResponse(this.createResponse(modifier), null, new TestInput(), null);
    Assertions.assertNotNull(
        processor.processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));
  }

  @Test
  void testCallerParametersApplyToAssertion() throws Exception {
    final String otherAudience = "https://other.example.com";
    final Consumer<Assertion> modifier =
        a -> a.getConditions().getAudienceRestrictions().get(0).getAudiences().get(0).setURI(otherAudience);

    Assertions.assertThrows(ResponseValidationException.class, () -> this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), null));

    final ValidationContext context = new ValidationContext(
        Map.of(SAML2AssertionValidationParameters.COND_VALID_AUDIENCES, Set.of(otherAudience)));
    Assertions.assertNotNull(this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), context));
  }

  @Test
  void testCallerOverridesStrictValidation() throws Exception {
    final Consumer<Assertion> modifier = a -> a.getAuthnStatements().clear();

    final ValidationContext strictContext =
        new ValidationContext(Map.of(CoreValidatorParameters.STRICT_VALIDATION, Boolean.TRUE));
    Assertions.assertThrows(ResponseValidationException.class, () -> this.createProcessor(false)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), strictContext));

    final ValidationContext nonStrictContext =
        new ValidationContext(Map.of(CoreValidatorParameters.STRICT_VALIDATION, Boolean.FALSE));
    Assertions.assertNotNull(this.createProcessor(true)
        .processSamlResponse(this.createResponse(modifier), null, new TestInput(), nonStrictContext));
  }

  private ResponseProcessorImpl createProcessor(final boolean strict) throws Exception {
    final MetadataResolver resolver = Mockito.mock(MetadataResolver.class);
    Mockito.when(resolver.resolveSingle(ArgumentMatchers.any())).thenAnswer(inv -> {
      final CriteriaSet criteria = inv.getArgument(0);
      final String entityID = criteria.get(EntityIdCriterion.class).getEntityId();
      return IDP_ENTITY_ID.equals(entityID) ? idpMetadata : SP_ENTITY_ID.equals(entityID) ? spMetadata : null;
    });

    final ResponseValidationSettings settings = new ResponseValidationSettings();
    settings.setStrictValidation(strict);

    final ResponseProcessorImpl processor = new ResponseProcessorImpl();
    processor.setMetadataResolver(resolver);
    processor.setMessageReplayChecker(new InMemoryReplayChecker());
    processor.setRequireEncryptedAssertions(false);
    processor.setResponseValidationSettings(settings);
    processor.initialize();
    return processor;
  }

  /**
   * Creates a signed and Base64-encoded response. The assertion is valid according to the Web Browser SSO profile
   * before the modifier is applied.
   */
  private String createResponse(final Consumer<Assertion> assertionModifier) throws Exception {
    final Instant now = Instant.now();

    final Assertion assertion = (Assertion) XMLObjectSupport.buildXMLObject(Assertion.DEFAULT_ELEMENT_NAME);
    assertion.setID("_" + UUID.randomUUID());
    assertion.setVersion(SAMLVersion.VERSION_20);
    assertion.setIssueInstant(now);
    assertion.setIssuer(issuer(IDP_ENTITY_ID));

    final Subject subject = (Subject) XMLObjectSupport.buildXMLObject(Subject.DEFAULT_ELEMENT_NAME);
    final NameID nameID = (NameID) XMLObjectSupport.buildXMLObject(NameID.DEFAULT_ELEMENT_NAME);
    nameID.setValue("user");
    subject.setNameID(nameID);
    final SubjectConfirmation confirmation =
        (SubjectConfirmation) XMLObjectSupport.buildXMLObject(SubjectConfirmation.DEFAULT_ELEMENT_NAME);
    confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
    final SubjectConfirmationData data =
        (SubjectConfirmationData) XMLObjectSupport.buildXMLObject(SubjectConfirmationData.DEFAULT_ELEMENT_NAME);
    data.setRecipient(SP_ACS);
    data.setInResponseTo(REQUEST_ID);
    data.setNotOnOrAfter(now.plusSeconds(300));
    confirmation.setSubjectConfirmationData(data);
    subject.getSubjectConfirmations().add(confirmation);
    assertion.setSubject(subject);

    final Conditions conditions = (Conditions) XMLObjectSupport.buildXMLObject(Conditions.DEFAULT_ELEMENT_NAME);
    conditions.setNotBefore(now.minusSeconds(10));
    conditions.setNotOnOrAfter(now.plusSeconds(300));
    final AudienceRestriction audienceRestriction =
        (AudienceRestriction) XMLObjectSupport.buildXMLObject(AudienceRestriction.DEFAULT_ELEMENT_NAME);
    final Audience audience = (Audience) XMLObjectSupport.buildXMLObject(Audience.DEFAULT_ELEMENT_NAME);
    audience.setURI(SP_ENTITY_ID);
    audienceRestriction.getAudiences().add(audience);
    conditions.getAudienceRestrictions().add(audienceRestriction);
    assertion.setConditions(conditions);

    final AuthnStatement authnStatement =
        (AuthnStatement) XMLObjectSupport.buildXMLObject(AuthnStatement.DEFAULT_ELEMENT_NAME);
    authnStatement.setAuthnInstant(now);
    final AuthnContext authnContext = (AuthnContext) XMLObjectSupport.buildXMLObject(AuthnContext.DEFAULT_ELEMENT_NAME);
    final AuthnContextClassRef classRef =
        (AuthnContextClassRef) XMLObjectSupport.buildXMLObject(AuthnContextClassRef.DEFAULT_ELEMENT_NAME);
    classRef.setURI(AuthnContext.PASSWORD_AUTHN_CTX);
    authnContext.setAuthnContextClassRef(classRef);
    authnStatement.setAuthnContext(authnContext);
    assertion.getAuthnStatements().add(authnStatement);

    assertionModifier.accept(assertion);

    final Response response = (Response) XMLObjectSupport.buildXMLObject(Response.DEFAULT_ELEMENT_NAME);
    response.setID("_" + UUID.randomUUID());
    response.setVersion(SAMLVersion.VERSION_20);
    response.setIssueInstant(now);
    response.setInResponseTo(REQUEST_ID);
    response.setDestination(SP_ACS);
    response.setIssuer(issuer(IDP_ENTITY_ID));
    final Status status = (Status) XMLObjectSupport.buildXMLObject(Status.DEFAULT_ELEMENT_NAME);
    final StatusCode statusCode = (StatusCode) XMLObjectSupport.buildXMLObject(StatusCode.DEFAULT_ELEMENT_NAME);
    statusCode.setValue(StatusCode.SUCCESS);
    status.setStatusCode(statusCode);
    response.setStatus(status);
    response.getAssertions().add(assertion);

    SAMLObjectSigner.sign(response, idpCredential, null, spMetadata);

    final String xml = SerializeSupport.nodeToString(XMLObjectSupport.marshall(response));
    return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
  }

  private static Issuer issuer(final String value) {
    final Issuer issuer = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    issuer.setValue(value);
    return issuer;
  }

  private static class TestInput implements ResponseProcessingInput {

    @Override
    public AuthnRequest getAuthnRequest(final String id) {
      return REQUEST_ID.equals(id) ? authnRequest : null;
    }

    @Override
    public String getRequestRelayState(final String id) {
      return null;
    }

    @Override
    public String getReceiveURL() {
      return SP_ACS;
    }

    @Override
    public Instant getReceiveInstant() {
      return Instant.now();
    }

    @Override
    public String getClientIpAddress() {
      return null;
    }

    @Override
    public X509Certificate getClientCertificate() {
      return null;
    }
  }

}
