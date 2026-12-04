package cc.coopersoft.keycloak.phone.providers.rest;

import cc.coopersoft.keycloak.phone.Utils;
import cc.coopersoft.keycloak.phone.providers.constants.TokenCodeType;
import cc.coopersoft.keycloak.phone.providers.exception.PhoneNumberInvalidException;
import cc.coopersoft.keycloak.phone.providers.spi.PhoneProvider;
import org.jboss.logging.Logger;
import org.jboss.resteasy.annotations.cache.NoCache;
import cc.coopersoft.keycloak.phone.authentication.forms.RegistrationPhoneVerificationCode;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.validation.Validation;

import jakarta.validation.constraints.NotBlank;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;
import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON_TYPE;

public class TokenCodeResource {

  private static final Logger logger = Logger.getLogger(TokenCodeResource.class);
  protected final KeycloakSession session;
  protected final TokenCodeType tokenCodeType;

  TokenCodeResource(KeycloakSession session, TokenCodeType tokenCodeType) {
    this.session = session;
    this.tokenCodeType = tokenCodeType;
  }

  @GET
  @NoCache
  @Path("")
  @Produces(APPLICATION_JSON)
  public Response getTokenCode(@NotBlank @QueryParam("phoneNumber") String phoneNumber,
      @QueryParam("kind") String kind) {

    if (Validation.isBlank(phoneNumber))
      throw new BadRequestException("Must supply a phone number");

    var phoneProvider = session.getProvider(PhoneProvider.class);

    try {
      phoneNumber = Utils.canonicalizePhoneNumber(session, phoneNumber);
    } catch (PhoneNumberInvalidException e) {
      throw new BadRequestException("Phone number is invalid");
    }
    if (!phoneProvider.allowsDestination(phoneNumber)) {
      throw new BadRequestException("Phone number is not supported");
    }
    // A registration code is texted to any number, so it is sent only where someone can register with one:
    // the realm allows registration and its registration form has the phone step.
    if (TokenCodeType.REGISTRATION.equals(tokenCodeType) && !registersByPhone(session.getContext().getRealm())) {
      throw new NotFoundException();
    }

    // Sign-in, reset and OTP codes are texted only to a number some user holds. A number nobody
    // holds goes through the same checks and limits without the text, so the answer (status,
    // expires_in, limits) does not tell who has an account.
    boolean deliver = TokenCodeType.REGISTRATION.equals(tokenCodeType) ||
        TokenCodeType.VERIFY.equals(tokenCodeType) ||
        Utils.findUserByPhone(session, session.getContext().getRealm(), phoneNumber).isPresent();
    logger.debug(String.format("Requested %s code to %s (texted: %s)", tokenCodeType.label, phoneNumber, deliver));
    int tokenExpiresIn = phoneProvider.sendTokenCode(phoneNumber,
        session.getContext().getConnection().getRemoteAddr(), tokenCodeType, kind, deliver);

    String response = String.format("{\"expires_in\":%s}", tokenExpiresIn);

    return Response.ok(response, APPLICATION_JSON_TYPE).build();
  }

  static boolean registersByPhone(RealmModel realm) {
    return realm.isRegistrationAllowed() && realm.getRegistrationFlow() != null
        && uses(realm, realm.getRegistrationFlow().getId(), RegistrationPhoneVerificationCode.PROVIDER_ID);
  }

  /** True when the flow, or a subflow of it, has an execution of {@code authenticator} that is not disabled. */
  private static boolean uses(RealmModel realm, String flowId, String authenticator) {
    return realm.getAuthenticationExecutionsStream(flowId).anyMatch(e -> !e.isDisabled()
        && (e.isAuthenticatorFlow() ? uses(realm, e.getFlowId(), authenticator) : authenticator.equals(e.getAuthenticator())));
  }
}
