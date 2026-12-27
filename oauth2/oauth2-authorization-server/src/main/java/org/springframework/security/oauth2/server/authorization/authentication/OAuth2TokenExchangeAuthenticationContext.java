/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.Assert;

/**
 * An {@link OAuth2AuthenticationContext} that holds an
 * {@link OAuth2TokenExchangeAuthenticationToken} and the authorizations involved in
 * the token exchange grant.
 *
 * @author Sharanya Sharma
 * @since 7.3
 * @see OAuth2TokenExchangeAuthenticationToken
 * @see OAuth2TokenExchangeAuthenticationProvider#setAuthenticationValidator
 */
public final class OAuth2TokenExchangeAuthenticationContext implements OAuth2AuthenticationContext {

	private final Map<Object, Object> context;

	private OAuth2TokenExchangeAuthenticationContext(Map<Object, Object> context) {
		this.context = Collections.unmodifiableMap(new HashMap<>(context));
	}

	@SuppressWarnings("unchecked")
	@Override
	public <V> @Nullable V get(Object key) {
		return hasKey(key) ? (V) this.context.get(key) : null;
	}

	@Override
	public boolean hasKey(Object key) {
		Assert.notNull(key, "key cannot be null");
		return this.context.containsKey(key);
	}

	/**
	 * Returns the token exchange authentication request.
	 * @return the token exchange authentication request
	 */
	public OAuth2TokenExchangeAuthenticationToken getAuthentication() {
		OAuth2TokenExchangeAuthenticationToken authentication = get(OAuth2TokenExchangeAuthenticationToken.class);
		Assert.notNull(authentication, "authentication cannot be null");
		return authentication;
	}

	/**
	 * Returns the registered client.
	 * @return the registered client
	 */
	public RegisteredClient getRegisteredClient() {
		RegisteredClient registeredClient = get(RegisteredClient.class);
		Assert.notNull(registeredClient, "registeredClient cannot be null");
		return registeredClient;
	}

	/**
	 * Returns the authorization associated with the subject token.
	 * @return the subject authorization
	 */
	public OAuth2Authorization getSubjectAuthorization() {
		OAuth2Authorization authorization = get(SubjectAuthorization.class);
		Assert.notNull(authorization, "subjectAuthorization cannot be null");
		return authorization;
	}

	/**
	 * Returns the authorization associated with the actor token, if present.
	 * @return the actor authorization, or {@code null}
	 */
	public @Nullable OAuth2Authorization getActorAuthorization() {
		return get(ActorAuthorization.class);
	}

	/**
	 * Creates a builder for the provided token exchange authentication request.
	 * @param authentication the token exchange authentication request
	 * @return the builder
	 */
	public static Builder with(OAuth2TokenExchangeAuthenticationToken authentication) {
		return new Builder(authentication);
	}

	private static final class SubjectAuthorization {
	}

	private static final class ActorAuthorization {
	}

	public static final class Builder extends AbstractBuilder<OAuth2TokenExchangeAuthenticationContext, Builder> {

		private Builder(OAuth2TokenExchangeAuthenticationToken authentication) {
			super(authentication);
		}

		/**
		 * Sets the registered client.
		 * @param registeredClient the registered client
		 * @return the builder
		 */
		public Builder registeredClient(RegisteredClient registeredClient) {
			return put(RegisteredClient.class, registeredClient);
		}

		/**
		 * Sets the authorization associated with the subject token.
		 * @param subjectAuthorization the subject authorization
		 * @return the builder
		 */
		public Builder subjectAuthorization(OAuth2Authorization subjectAuthorization) {
			return put(SubjectAuthorization.class, subjectAuthorization);
		}

		/**
		 * Sets the authorization associated with the actor token, if present.
		 * @param actorAuthorization the actor authorization
		 * @return the builder
		 */
		public Builder actorAuthorization(@Nullable OAuth2Authorization actorAuthorization) {
			if (actorAuthorization != null) {
				put(ActorAuthorization.class, actorAuthorization);
			}
			return this;
		}

		/**
		 * Builds a new token exchange authentication context.
		 * @return the token exchange authentication context
		 */
		@Override
		public OAuth2TokenExchangeAuthenticationContext build() {
			Assert.notNull(get(OAuth2TokenExchangeAuthenticationToken.class), "authentication cannot be null");
			Assert.notNull(get(RegisteredClient.class), "registeredClient cannot be null");
			Assert.notNull(get(SubjectAuthorization.class), "subjectAuthorization cannot be null");
			return new OAuth2TokenExchangeAuthenticationContext(getContext());
		}

	}
}
