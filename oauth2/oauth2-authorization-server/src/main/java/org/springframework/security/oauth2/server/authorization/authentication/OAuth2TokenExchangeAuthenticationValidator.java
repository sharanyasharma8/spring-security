/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.util.Set;
import java.util.function.Consumer;

import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * Validators for OAuth 2.0 Token Exchange Grant requests.
 *
 * @author Sharanya Sharma
 * @since 7.3
 * @see OAuth2TokenExchangeAuthenticationContext
 * @see OAuth2TokenExchangeAuthenticationProvider#setAuthenticationValidator
 */
public final class OAuth2TokenExchangeAuthenticationValidator {

	/**
	 * Validates that the effective requested scopes are registered for the client.
	 * This preserves the default token exchange scope validation behavior.
	 */
	public static final Consumer<OAuth2TokenExchangeAuthenticationContext> DEFAULT_SCOPE_VALIDATOR =
			OAuth2TokenExchangeAuthenticationValidator::validateClientScopes;

	/**
	 * Validates that requested scopes are a subset of the subject authorization scopes.
	 * This can be composed with {@link #DEFAULT_SCOPE_VALIDATOR} when a deployment
	 * requires exchanged tokens to retain the subject token's scope restrictions.
	 */
	public static final Consumer<OAuth2TokenExchangeAuthenticationContext> SUBJECT_SCOPE_VALIDATOR =
			OAuth2TokenExchangeAuthenticationValidator::validateSubjectScopes;

	private OAuth2TokenExchangeAuthenticationValidator() {
	}

	private static Set<String> getEffectiveScopes(OAuth2TokenExchangeAuthenticationContext context) {
		Set<String> requestedScopes = context.getAuthentication().getScopes();
		if (!requestedScopes.isEmpty()) {
			return requestedScopes;
		}
		return context.getSubjectAuthorization().getAuthorizedScopes();
	}

	private static void validateClientScopes(OAuth2TokenExchangeAuthenticationContext context) {
		RegisteredClient registeredClient = context.getRegisteredClient();
		if (!registeredClient.getScopes().containsAll(getEffectiveScopes(context))) {
			throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
		}
	}

	private static void validateSubjectScopes(OAuth2TokenExchangeAuthenticationContext context) {
		OAuth2Authorization subjectAuthorization = context.getSubjectAuthorization();
		if (!subjectAuthorization.getAuthorizedScopes().containsAll(getEffectiveScopes(context))) {
			throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
		}
	}
}
