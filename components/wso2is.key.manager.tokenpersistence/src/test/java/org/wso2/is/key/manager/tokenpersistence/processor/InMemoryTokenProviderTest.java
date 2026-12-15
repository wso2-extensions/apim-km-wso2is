/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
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

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.junit4.PowerMockRunner;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.util.JWTUtils;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.is.key.manager.tokenpersistence.PersistenceConstants;
import org.wso2.is.key.manager.tokenpersistence.internal.ServiceReferenceHolder;
import org.wso2.is.key.manager.tokenpersistence.utils.TokenMgtUtil;

import java.util.Date;
import java.util.Optional;

/**
 * Tests that InMemoryTokenProvider takes the user from a usable OAuthCache entry instead of resolving it from the
 * user stores on every validation, while still checking the signature and revocation.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({TokenMgtUtil.class, JWTUtils.class})
public class InMemoryTokenProviderTest {

    private static final String TOKEN = "header.payload.signature";
    private static final String JTI = "4c7a8f0e-62a1-4d6b-9a39-1d3f0b8e5c21";
    private static final String USER_ID = "4b4414e1-916b-4475-aaee-6b0751c29ff6";
    private static final String CLIENT_ID = "testClientId";
    private static final String TENANT_DOMAIN = "carbon.super";

    private final InMemoryTokenProvider tokenProvider = new InMemoryTokenProvider();
    private SignedJWT signedJWT;
    private JWTClaimsSet claimsSet;
    private AuthenticatedUser resolvedUser;

    @Before
    public void init() throws Exception {

        long now = System.currentTimeMillis();
        claimsSet = new JWTClaimsSet.Builder()
                .jwtID(JTI)
                .subject(USER_ID)
                .issueTime(new Date(now))
                .expirationTime(new Date(now + 3600_000L))
                .claim(PersistenceConstants.JWTClaim.AUTHORIZATION_PARTY, CLIENT_ID)
                .claim(OAuth2Constants.ENTITY_ID, USER_ID)
                .build();
        signedJWT = Mockito.mock(SignedJWT.class);
        resolvedUser = createUser(TENANT_DOMAIN);

        PowerMockito.mockStatic(JWTUtils.class);
        PowerMockito.when(JWTUtils.isJWT(TOKEN)).thenReturn(true);
        PowerMockito.when(JWTUtils.checkExpirationTime(Mockito.any(Date.class))).thenReturn(true);

        PowerMockito.mockStatic(TokenMgtUtil.class);
        PowerMockito.when(TokenMgtUtil.parseJWT(TOKEN)).thenReturn(signedJWT);
        PowerMockito.when(TokenMgtUtil.getTokenJWTClaims(signedJWT)).thenReturn(claimsSet);
        PowerMockito.when(TokenMgtUtil.getTokenIdentifier(claimsSet)).thenReturn(JTI);
        PowerMockito.when(TokenMgtUtil.isRefreshTokenType(claimsSet)).thenReturn(false);
        PowerMockito.when(TokenMgtUtil.getAuthenticatedUser(claimsSet)).thenReturn(resolvedUser);
        PowerMockito.when(TokenMgtUtil.getScopes(Mockito.any())).thenReturn(new String[0]);
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.empty());

        TenantManager tenantManager = Mockito.mock(TenantManager.class);
        Mockito.when(tenantManager.getTenantId(TENANT_DOMAIN)).thenReturn(-1234);
        RealmService realmService = Mockito.mock(RealmService.class);
        Mockito.when(realmService.getTenantManager()).thenReturn(tenantManager);
        ServiceReferenceHolder.getInstance().setRealmService(realmService);
    }

    @After
    public void cleanUp() {

        ServiceReferenceHolder.getInstance().setRealmService(null);
    }

    @Test
    public void testUsableCachedTokenSkipsUserResolution() throws Exception {

        AccessTokenDO cachedToken = createCachedToken(CLIENT_ID, createUser(TENANT_DOMAIN));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));

        AccessTokenDO result = tokenProvider.getVerifiedAccessToken(TOKEN, false);

        Assert.assertSame(cachedToken, result);
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.never());
        TokenMgtUtil.getAuthenticatedUser(Mockito.any(JWTClaimsSet.class));
        // The signature is still verified, with the user from the cache.
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.validateJWTSignature(signedJWT, claimsSet, cachedToken.getAuthzUser());
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.never());
        TokenMgtUtil.addTokenToCache(Mockito.anyString(), Mockito.any(AccessTokenDO.class));
    }

    @Test
    public void testCachedTokenOfAnotherClientResolvesUser() throws Exception {

        AccessTokenDO cachedToken = createCachedToken("anotherClientId", createUser(TENANT_DOMAIN));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));

        AccessTokenDO result = tokenProvider.getVerifiedAccessToken(TOKEN, false);

        Assert.assertNotSame(cachedToken, result);
        Assert.assertSame(resolvedUser, result.getAuthzUser());
        Assert.assertEquals(CLIENT_ID, result.getConsumerKey());
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.getAuthenticatedUser(claimsSet);
    }

    @Test
    public void testCachedTokenWithoutUserTenantResolvesUser() throws Exception {

        AccessTokenDO cachedToken = createCachedToken(CLIENT_ID, createUser(null));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));

        AccessTokenDO result = tokenProvider.getVerifiedAccessToken(TOKEN, false);

        Assert.assertSame(resolvedUser, result.getAuthzUser());
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.getAuthenticatedUser(claimsSet);
    }

    @Test
    public void testCacheMissResolvesUserAndCachesToken() throws Exception {

        AccessTokenDO result = tokenProvider.getVerifiedAccessToken(TOKEN, false);

        Assert.assertSame(resolvedUser, result.getAuthzUser());
        Assert.assertEquals(JTI, result.getAccessToken());
        Assert.assertEquals(-1234, result.getTenantID());
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.getAuthenticatedUser(claimsSet);
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.addTokenToCache(JTI, result);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testRevokedTokenIsRejectedEvenWhenCached() throws Exception {

        AccessTokenDO cachedToken = createCachedToken(CLIENT_ID, createUser(TENANT_DOMAIN));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));
        PowerMockito.when(TokenMgtUtil.isTokenRevokedDirectly(JTI, CLIENT_ID)).thenReturn(true);

        tokenProvider.getVerifiedAccessToken(TOKEN, false);
    }

    @Test
    public void testIndirectlyRevokedTokenIsRejectedEvenWhenCached() throws Exception {

        // A user or app event, such as deleting the user or the app, revokes the token. The user is no longer
        // resolved on a cache hit, so this check is what rejects the cached token.
        AccessTokenDO cachedToken = createCachedToken(CLIENT_ID, createUser(TENANT_DOMAIN));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));
        PowerMockito.when(TokenMgtUtil.isTokenRevokedIndirectly(Mockito.eq(claimsSet),
                Mockito.same(cachedToken.getAuthzUser()))).thenReturn(true);

        try {
            tokenProvider.getVerifiedAccessToken(TOKEN, false);
            Assert.fail("A token revoked by a user or app event must be rejected even when it is cached.");
        } catch (IllegalArgumentException e) {
            // Expected: the token is not active.
        }
        // The event is checked, and the cache cleared, with the user of the cached entry.
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.times(1));
        TokenMgtUtil.isTokenRevokedIndirectly(Mockito.eq(claimsSet), Mockito.same(cachedToken.getAuthzUser()));
        PowerMockito.verifyStatic(TokenMgtUtil.class, Mockito.never());
        TokenMgtUtil.getAuthenticatedUser(Mockito.any(JWTClaimsSet.class));
    }

    @Test
    public void testIndirectlyRevokedCachedTokenIsNotReturnedWhenExpiredIncluded() throws Exception {

        AccessTokenDO cachedToken = createCachedToken(CLIENT_ID, createUser(TENANT_DOMAIN));
        PowerMockito.when(TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet)).thenReturn(Optional.of(cachedToken));
        PowerMockito.when(TokenMgtUtil.isTokenRevokedIndirectly(Mockito.eq(claimsSet),
                Mockito.same(cachedToken.getAuthzUser()))).thenReturn(true);

        Assert.assertNull(tokenProvider.getVerifiedAccessToken(TOKEN, true));
    }

    private AccessTokenDO createCachedToken(String consumerKey, AuthenticatedUser user) {

        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken(JTI);
        accessTokenDO.setConsumerKey(consumerKey);
        accessTokenDO.setAuthzUser(user);
        return accessTokenDO;
    }

    private AuthenticatedUser createUser(String tenantDomain) {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName("user1@example.com");
        user.setUserId(USER_ID);
        user.setTenantDomain(tenantDomain);
        user.setFederatedUser(true);
        return user;
    }
}
