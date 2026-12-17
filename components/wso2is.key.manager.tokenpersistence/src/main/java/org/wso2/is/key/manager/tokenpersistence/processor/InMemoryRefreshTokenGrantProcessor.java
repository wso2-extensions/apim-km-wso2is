/*
 * Copyright (c) 2024-2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.is.key.manager.tokenpersistence.processor;

import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.base.IdentityConstants;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheEntry;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.tokenprocessor.DefaultRefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.RefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.AccessTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.is.key.manager.tokenpersistence.PersistenceConstants;
import org.wso2.is.key.manager.tokenpersistence.internal.ServiceReferenceHolder;
import org.wso2.is.key.manager.tokenpersistence.utils.TokenMgtUtil;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Refresh token grant processor to handle jwt refresh tokens during in memory token persistence scenarios. Works with
 * both migrated Opaque refresh tokens and JWTs. When issuing new access token, this does not update the
 * AuthorizationGrantCache, since old access token cannot be invalidated.
 */
public class InMemoryRefreshTokenGrantProcessor implements RefreshTokenGrantProcessor {

    private static final Log log = LogFactory.getLog(InMemoryRefreshTokenGrantProcessor.class);
    static final String REFRESH_TOKEN_LOCK_ID = "InMemoryRefreshTokenLockId";
    private static final String REFRESH_TOKEN_LOCK_ID_PREFIX = "refresh-token-lock:";
    // Refresh tokens issued before token persistence was disabled are still stored in the access token table.
    private final RefreshTokenGrantProcessor persistedRefreshTokenGrantProcessor =
            new DefaultRefreshTokenGrantProcessor();

    @Override
    public RefreshTokenValidationDataDO validateRefreshToken(OAuthTokenReqMessageContext tokenReqMessageContext)
            throws IdentityOAuth2Exception {

        OAuth2AccessTokenReqDTO tokenReq = tokenReqMessageContext.getOauth2AccessTokenReqDTO();
        RefreshTokenValidationDataDO validationBean = OAuth2ServiceComponentHolder.getInstance().getTokenProvider()
                .getVerifiedRefreshToken(tokenReq.getRefreshToken(), tokenReq.getClientId());
        if (validationBean == null) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Invalid Refresh Token provided for Client with Client Id : %s",
                        tokenReq.getClientId()));
            }
            throw new IdentityOAuth2Exception("Valid refresh token data not found");
        }
        return validationBean;
    }

    @Override
    public void persistNewToken(OAuthTokenReqMessageContext tokenReqMessageContext, AccessTokenDO accessTokenBean,
                                String userStoreDomain, String clientId) throws IdentityOAuth2Exception {

        OAuth2AccessTokenReqDTO tokenReq = tokenReqMessageContext.getOauth2AccessTokenReqDTO();
        RefreshTokenValidationDataDO oldRefreshToken =
                (RefreshTokenValidationDataDO) tokenReqMessageContext.getProperty(
                        PersistenceConstants.PREV_ACCESS_TOKEN);
        if (log.isDebugEnabled()) {
            if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.REFRESH_TOKEN)) {
                log.debug(String.format("Invalidating previous refresh token (hashed): %s",
                        DigestUtils.sha256Hex(oldRefreshToken.getRefreshToken())));
            } else {
                log.debug("Invalidating previous refresh token.");
            }
        }
        if (oldRefreshToken.getProperty(PersistenceConstants.IS_PERSISTED) != null &&
                (boolean) oldRefreshToken.getProperty(PersistenceConstants.IS_PERSISTED)) {
            // Refresh token is persisted (migrated).
            // Set the previous access token state to "INACTIVE" and store new access token in single db connection.
            OAuthTokenPersistenceFactory.getInstance().getAccessTokenDAO()
                    .invalidateAndCreateNewAccessToken(oldRefreshToken.getTokenId(),
                            OAuthConstants.TokenStates.TOKEN_STATE_INACTIVE, clientId,
                            UUID.randomUUID().toString(), accessTokenBean, userStoreDomain,
                            oldRefreshToken.getGrantType());
        } else {
            long tokenExpirationTime = oldRefreshToken.getIssuedTime().getTime()
                    + oldRefreshToken.getValidityPeriodInMillis();
            // OAuthApp will be retrieved from cache internally.
            Optional<OAuthAppDO> oAuthAppDO = TokenMgtUtil.getOAuthApp(tokenReq.getClientId());
            if (oAuthAppDO.isPresent()) {
                if (tokenReqMessageContext.getProperty(REFRESH_TOKEN_LOCK_ID) != null) {
                    // The old refresh token was already marked as invalid when it was locked for this request.
                    if (log.isDebugEnabled()) {
                        log.debug("Previous refresh token is already invalidated by the refresh token lock.");
                    }
                } else if (isRenewRefreshToken(oAuthAppDO.get().getRenewRefreshTokenEnabled())) {
                    // Make the old refresh token inactive and persist it.
                    ServiceReferenceHolder.getInstance().getInvalidTokenPersistenceService()
                            .addInvalidToken(oldRefreshToken.getRefreshToken(), clientId, tokenExpirationTime);
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("OAuth App not found for Client Id: %s", tokenReq.getClientId()));
                }
                throw new IdentityOAuth2Exception("OAuth App not found for Client Id: " + tokenReq.getClientId());
            }
        }
    }

    @Override
    public AccessTokenDO createAccessTokenBean(OAuthTokenReqMessageContext tokReqMsgCtx,
                                               OAuth2AccessTokenReqDTO tokenReq,
                                               RefreshTokenValidationDataDO validationBean, String tokenType) {

        Timestamp timestamp = new Timestamp(new Date().getTime());
        String tokenId = UUID.randomUUID().toString();
        tokReqMsgCtx.addProperty(OAuth2Constants.USER_SESSION_ID, tokenId);
        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setConsumerKey(tokenReq.getClientId());
        accessTokenDO.setAuthzUser(tokReqMsgCtx.getAuthorizedUser());
        accessTokenDO.setScope(tokReqMsgCtx.getScope());
        accessTokenDO.setTokenType(tokenType);
        accessTokenDO.setTokenState(OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE);
        accessTokenDO.setTokenId(tokenId);
        accessTokenDO.setGrantType(tokenReq.getGrantType());
        accessTokenDO.setIssuedTime(timestamp);
        accessTokenDO.setTokenBinding(tokReqMsgCtx.getTokenBinding());
        // If refresh token in request was consented, set the consented true on new access token and refresh token.
        if (OAuth2ServiceComponentHolder.isConsentedTokenColumnEnabled() && validationBean.isConsented()) {
            accessTokenDO.setIsConsentedToken(true);
            tokReqMsgCtx.setConsentedToken(true);
        }
        return accessTokenDO;
    }

    @Override
    public boolean isLatestRefreshToken(OAuth2AccessTokenReqDTO tokenReq, RefreshTokenValidationDataDO validationBean,
                                        String userStoreDomain) {

        return true;
    }

    @Override
    public boolean lockRefreshToken(OAuthTokenReqMessageContext tokReqMsgCtx,
                                    RefreshTokenValidationDataDO validationBean, String userStoreDomain)
            throws IdentityOAuth2Exception {

        if (isPersistedRefreshToken(validationBean)) {
            return persistedRefreshTokenGrantProcessor.lockRefreshToken(tokReqMsgCtx, validationBean,
                    userStoreDomain);
        }
        String clientId = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getClientId();
        Optional<OAuthAppDO> oAuthAppDO = TokenMgtUtil.getOAuthApp(clientId);
        if (!oAuthAppDO.isPresent()) {
            throw new IdentityOAuth2Exception("OAuth App not found for Client Id: " + clientId);
        }
        if (!isRenewRefreshToken(oAuthAppDO.get().getRenewRefreshTokenEnabled())) {
            // The same refresh token is reused when refresh token renewal is disabled. Hence, it is not locked.
            return true;
        }
        // The lock id is derived from the refresh token, so only one request can add the invalid token entry.
        String lockId = UUID.nameUUIDFromBytes((REFRESH_TOKEN_LOCK_ID_PREFIX + clientId + ":"
                + validationBean.getRefreshToken()).getBytes(StandardCharsets.UTF_8)).toString();
        long tokenExpirationTime = validationBean.getIssuedTime().getTime()
                + validationBean.getValidityPeriodInMillis();
        boolean locked = ServiceReferenceHolder.getInstance().getInvalidTokenPersistenceService()
                .addInvalidTokenIfAbsent(lockId, validationBean.getRefreshToken(), clientId, tokenExpirationTime);
        if (locked) {
            tokReqMsgCtx.addProperty(REFRESH_TOKEN_LOCK_ID, lockId);
        } else if (log.isDebugEnabled()) {
            log.debug(String.format("Refresh token of client id: %s is already used by another refresh grant "
                    + "request.", clientId));
        }
        return locked;
    }

    @Override
    public void unlockRefreshToken(OAuthTokenReqMessageContext tokReqMsgCtx,
                                   RefreshTokenValidationDataDO validationBean, String userStoreDomain) {

        if (isPersistedRefreshToken(validationBean)) {
            persistedRefreshTokenGrantProcessor.unlockRefreshToken(tokReqMsgCtx, validationBean, userStoreDomain);
            return;
        }
        String lockId = (String) tokReqMsgCtx.getProperty(REFRESH_TOKEN_LOCK_ID);
        if (lockId == null) {
            return;
        }
        try {
            ServiceReferenceHolder.getInstance().getInvalidTokenPersistenceService().removeInvalidToken(lockId);
            if (log.isDebugEnabled()) {
                log.debug("Released the refresh token lock with id: " + lockId);
            }
        } catch (IdentityOAuth2Exception e) {
            log.warn("Error while releasing the refresh token lock with id: " + lockId + ". The refresh token "
                    + "cannot be used again.", e);
        }
    }

    private boolean isPersistedRefreshToken(RefreshTokenValidationDataDO validationBean) {

        Object isPersisted = validationBean.getProperty(PersistenceConstants.IS_PERSISTED);
        return isPersisted != null && (boolean) isPersisted;
    }

    /**
     * Evaluate if renew refresh token.
     *
     * @param renewRefreshToken Renew refresh token config value from OAuthApp.
     * @return Evaluated refresh token state
     */
    private boolean isRenewRefreshToken(String renewRefreshToken) {

        if (StringUtils.isNotBlank(renewRefreshToken)) {
            if (log.isDebugEnabled()) {
                log.debug("Reading the Oauth application specific renew refresh token value as " + renewRefreshToken
                        + " from the IDN_OIDC_PROPERTY table.");
            }
            return Boolean.parseBoolean(renewRefreshToken);
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Reading the global renew refresh token value from the identity.xml");
            }
            return OAuthServerConfiguration.getInstance().isRefreshTokenRenewalEnabled();
        }
    }

    @Override
    public void addUserAttributesToCache(AccessTokenDO accessTokenBean, OAuthTokenReqMessageContext msgCtx) {

        RefreshTokenValidationDataDO oldAccessToken =
                (RefreshTokenValidationDataDO) msgCtx.getProperty(PersistenceConstants.PREV_ACCESS_TOKEN);
        if (oldAccessToken.getAccessToken() == null) {
            if (oldAccessToken.getTokenId() != null && accessTokenBean.getTokenId() != null) {
                AuthorizationGrantCacheEntry existingGrantCacheEntry = AuthorizationGrantCache.getInstance()
                        .getFromSessionStore(oldAccessToken.getTokenId());
                if (existingGrantCacheEntry == null && isStoredEntryLookupApplicable(msgCtx)) {
                    existingGrantCacheEntry = AuthorizationGrantCache.getInstance()
                            .getFromSessionStore(oldAccessToken.getTokenId(), OAuth2Constants.STORE_OPERATION);
                }
                if (existingGrantCacheEntry != null) {
                    setAuthorizationGrantCacheValidity(existingGrantCacheEntry, accessTokenBean);
                    // This new method has introduced in order to resolve a regression occurred : wso2/product-is#4366.
                    AuthorizationGrantCache.getInstance().clearFromSessionStore(oldAccessToken.getTokenId());
                    AuthorizationGrantCache.getInstance().storeToSessionStore(accessTokenBean.getTokenId(),
                            existingGrantCacheEntry);
                }
            }
        } else {
            AuthorizationGrantCacheKey oldAuthorizationGrantCacheKey = new AuthorizationGrantCacheKey(oldAccessToken
                    .getAccessToken());
            if (log.isDebugEnabled()) {
                log.debug("Getting AuthorizationGrantCacheEntry using access token id: "
                        + accessTokenBean.getTokenId());
            }
            AuthorizationGrantCacheEntry grantCacheEntry =
                    AuthorizationGrantCache.getInstance().getValueFromCacheByTokenId(oldAuthorizationGrantCacheKey,
                            oldAccessToken.getTokenId());
            if (grantCacheEntry == null && isStoredEntryLookupApplicable(msgCtx)) {
                grantCacheEntry = AuthorizationGrantCache.getInstance()
                        .getValueFromCacheByTokenId(oldAuthorizationGrantCacheKey, oldAccessToken.getTokenId(),
                                OAuth2Constants.STORE_OPERATION);
            }
            if (grantCacheEntry != null) {
                if (log.isDebugEnabled()) {
                    log.debug("Getting user attributes cached against the previous access token with access token id: "
                            + oldAccessToken.getTokenId());
                }
                AuthorizationGrantCacheKey authorizationGrantCacheKey = new AuthorizationGrantCacheKey(accessTokenBean
                        .getAccessToken());
                if (StringUtils.isNotBlank(accessTokenBean.getTokenId())) {
                    grantCacheEntry.setTokenId(accessTokenBean.getTokenId());
                } else {
                    grantCacheEntry.setTokenId(null);
                }
                setAuthorizationGrantCacheValidity(grantCacheEntry, accessTokenBean);
                // This new method has introduced in order to resolve a regression occurred : wso2/product-is#4366.
                AuthorizationGrantCache.getInstance().clearCacheEntryByTokenId(oldAuthorizationGrantCacheKey,
                        oldAccessToken.getTokenId());
                AuthorizationGrantCache.getInstance().addToCacheByToken(authorizationGrantCacheKey, grantCacheEntry);
            }
        }
    }

    /**
     * Sets the authorization grant cache validity period using refresh token validity period.
     *
     * @param authorizationGrantCacheEntry Authorization grant cache entry.
     * @param accessTokenDO Access token object.
     */
    private void setAuthorizationGrantCacheValidity(AuthorizationGrantCacheEntry authorizationGrantCacheEntry,
                                                    AccessTokenDO accessTokenDO) {

        long refreshTokenValidityPeriodInMillis = accessTokenDO.getRefreshTokenValidityPeriodInMillis();
        if (refreshTokenValidityPeriodInMillis > 0) {
            if (log.isDebugEnabled()) {
                log.debug("Setting cache validity period to refresh token validity: "
                        + refreshTokenValidityPeriodInMillis + "ms");
            }
            authorizationGrantCacheEntry.setValidityPeriod(
                    TimeUnit.MILLISECONDS.toNanos(refreshTokenValidityPeriodInMillis));
        } else {
            // Token is configured to never expire, use max value for cache validity.
            log.debug("Token configured with no expiry. Setting cache validity to maximum value.");
            authorizationGrantCacheEntry.setValidityPeriod(Long.MAX_VALUE);
        }
    }

    /**
     * Checks whether the latest stored cache entry of the previous token should be read when it is not found
     * (federated users with JWT tokens only).
     *
     * @param msgCtx Token request message context.
     * @return true if the stored entry lookup is applicable.
     */
    private boolean isStoredEntryLookupApplicable(OAuthTokenReqMessageContext msgCtx) {

        if (msgCtx.getAuthorizedUser() == null || !msgCtx.getAuthorizedUser().isFederatedUser()) {
            return false;
        }
        OAuthAppDO oAuthAppDO = (OAuthAppDO) msgCtx.getProperty(AccessTokenIssuer.OAUTH_APP_DO);
        return oAuthAppDO != null && OAuth2Util.JWT.equals(oAuthAppDO.getTokenType());
    }
}
