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
package org.wso2.is.key.manager.tokenpersistence.utils;

import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.core.classloader.annotations.SuppressStaticInitializationFor;
import org.powermock.modules.junit4.PowerMockRunner;
import org.powermock.reflect.Whitebox;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserSessionException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.store.UserSessionStore;
import org.wso2.carbon.identity.oauth.OAuthUtil;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.user.core.UserRealm;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.is.key.manager.tokenpersistence.PersistenceConstants;
import org.wso2.is.key.manager.tokenpersistence.internal.ServiceReferenceHolder;
import org.wso2.is.key.manager.tokenpersistence.model.InvalidTokenPersistenceService;

import java.util.Collections;
import java.util.Date;
import java.util.Optional;

/**
 * This class tests the TokenMgtUtil class for resolving federated users from the user session store, and for reading
 * access tokens from the OAuthCache of the right tenant.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({UserSessionStore.class, TokenMgtUtil.class, OAuth2Util.class, OAuthUtil.class})
@SuppressStaticInitializationFor({"org.wso2.carbon.identity.oauth2.util.OAuth2Util",
        "org.wso2.carbon.identity.oauth.OAuthUtil"})
public class TokenMgtUtilTest {

    private static final String USER_ID = "4b4414e1-916b-4475-aaee-6b0751c29ff6";
    private static final String USER_NAME = "user1@example.com";
    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String OTHER_TENANT_DOMAIN = "example.com";
    private static final String IDP_NAME = "TestIdP";
    private static final String CLIENT_ID = "testClientId";
    private static final String JTI = "4c7a8f0e-62a1-4d6b-9a39-1d3f0b8e5c21";

    private UserSessionStore userSessionStore;

    @Before
    public void init() {

        userSessionStore = Mockito.mock(UserSessionStore.class);
        PowerMockito.mockStatic(UserSessionStore.class);
        PowerMockito.when(UserSessionStore.getInstance()).thenReturn(userSessionStore);
    }

    @After
    public void cleanUp() {

        ServiceReferenceHolder.getInstance().setRealmService(null);
        ServiceReferenceHolder.getInstance().setInvalidTokenPersistenceService(null);
        Whitebox.setInternalState(OAuthCache.class, "instance", (OAuthCache) null);
    }

    @Test
    public void testGetAuthenticatedUserLooksUpFederatedUserOnceWhenTenantsMatch() throws Exception {

        AbstractUserStoreManager userStoreManager = mockUserStoreWithoutUser();
        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(createSessionUser("FEDERATED"));

        AuthenticatedUser authenticatedUser =
                TokenMgtUtil.getAuthenticatedUser(createFederatedUserClaims(TENANT_DOMAIN, TENANT_DOMAIN));

        // The app tenant is the same as the user tenant, so the user stores are searched only once.
        Mockito.verify(userStoreManager, Mockito.times(1)).getUserNameFromUserID(USER_ID);
        Assert.assertTrue(authenticatedUser.isFederatedUser());
        Assert.assertEquals(USER_NAME, authenticatedUser.getUserName());
        Assert.assertEquals(USER_ID, authenticatedUser.getAuthenticatedSubjectIdentifier());
    }

    @Test
    public void testGetAuthenticatedUserLooksUpAppTenantWhenTenantsDiffer() throws Exception {

        AbstractUserStoreManager userStoreManager = mockUserStoreWithoutUser();
        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(createSessionUser("FEDERATED"));

        AuthenticatedUser authenticatedUser =
                TokenMgtUtil.getAuthenticatedUser(createFederatedUserClaims(OTHER_TENANT_DOMAIN, TENANT_DOMAIN));

        // The app tenant differs from the user tenant, so the user stores of both tenants are searched.
        Mockito.verify(userStoreManager, Mockito.times(2)).getUserNameFromUserID(USER_ID);
        Assert.assertTrue(authenticatedUser.isFederatedUser());
        Assert.assertEquals(USER_NAME, authenticatedUser.getUserName());
    }

    @Test
    public void testCreateFederatedAuthenticatedUserSkipsFederatedDomain() throws Exception {

        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(createSessionUser("FEDERATED"));

        AuthenticatedUser authenticatedUser = TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);

        Assert.assertNull("Reserved FEDERATED marker should not be set as the user store domain",
                authenticatedUser.getUserStoreDomain());
        Assert.assertEquals(USER_NAME, authenticatedUser.getUserName());
        Assert.assertEquals(TENANT_DOMAIN, authenticatedUser.getTenantDomain());
        Assert.assertEquals(IDP_NAME, authenticatedUser.getFederatedIdPName());
        Assert.assertEquals(USER_ID, authenticatedUser.getUserId());
        Assert.assertTrue(authenticatedUser.isFederatedUser());
    }

    @Test
    public void testCreateFederatedAuthenticatedUserSkipsFederatedDomainWithIdPSuffix() throws Exception {

        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(createSessionUser("FEDERATED:" + IDP_NAME));

        AuthenticatedUser authenticatedUser = TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);

        Assert.assertNull(authenticatedUser.getUserStoreDomain());
        Assert.assertEquals(USER_NAME, authenticatedUser.getUserName());
    }

    @Test
    public void testCreateFederatedAuthenticatedUserKeepsUserStoreDomain() throws Exception {

        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(createSessionUser("PRIMARY"));

        AuthenticatedUser authenticatedUser = TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);

        Assert.assertEquals("PRIMARY", authenticatedUser.getUserStoreDomain());
        Assert.assertEquals(USER_NAME, authenticatedUser.getUserName());
        Assert.assertTrue(authenticatedUser.isFederatedUser());
    }

    @Test
    public void testCreateFederatedAuthenticatedUserDoesNotModifySessionUser() throws Exception {

        AuthenticatedUser sessionUser = createSessionUser("FEDERATED");
        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(sessionUser);

        AuthenticatedUser authenticatedUser = TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);

        Assert.assertNotSame(sessionUser, authenticatedUser);
        Assert.assertEquals("FEDERATED", sessionUser.getUserStoreDomain());
    }

    @Test(expected = IdentityOAuth2Exception.class)
    public void testCreateFederatedAuthenticatedUserWhenUserNotFound() throws Exception {

        Mockito.when(userSessionStore.getUser(USER_ID)).thenReturn(null);

        TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);
    }

    @Test(expected = IdentityOAuth2Exception.class)
    public void testCreateFederatedAuthenticatedUserWhenSessionStoreFails() throws Exception {

        Mockito.when(userSessionStore.getUser(USER_ID)).thenThrow(new UserSessionException("error"));

        TokenMgtUtil.createFederatedAuthenticatedUser(USER_ID);
    }

    @Test
    public void testGetTokenDOFromCacheFindsTenantUserTokenInAppTenant() throws Exception {

        // A tenant user calls the userinfo endpoint without a tenant in the URL: the request tenant is the super
        // tenant, while the token is cached in the tenant of the user, which is also the tenant of the app.
        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, OTHER_TENANT_DOMAIN);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN)).thenReturn(cachedToken);

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertTrue(result.isPresent());
        Assert.assertSame(cachedToken, result.get());
        Mockito.verify(oAuthCache).getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN);
        Mockito.verify(oAuthCache).getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN);
    }

    @Test
    public void testGetTokenDOFromCacheReadsOnceWhenTenantsMatch() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN)).thenReturn(cachedToken);

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertSame(cachedToken, result.orElse(null));
        Mockito.verify(oAuthCache, Mockito.times(1))
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
    }

    @Test
    public void testGetTokenDOFromCacheMissesInEveryTenant() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, OTHER_TENANT_DOMAIN);

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertFalse(result.isPresent());
        Mockito.verify(oAuthCache, Mockito.times(2))
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
    }

    @Test
    public void testGetTokenDOFromCacheSkipsAppTenantOfUnknownClient() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, null);
        PowerMockito.when(OAuth2Util.getTenantDomainOfOauthApp(CLIENT_ID))
                .thenThrow(new InvalidOAuthClientException("Invalid client"));

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertFalse(result.isPresent());
        Mockito.verify(oAuthCache, Mockito.times(1)).getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN);
        Mockito.verify(oAuthCache, Mockito.times(1))
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
    }

    @Test
    public void testGetTokenDOFromCacheReadsUserTenantOfTokenFirst() throws Exception {

        // The token names the tenant of the user, which is where OAuthCache keeps it, so one read is enough.
        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN)).thenReturn(cachedToken);
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder(createTokenClaims())
                .claim(PersistenceConstants.JWTClaim.USER_DOMAIN, OTHER_TENANT_DOMAIN)
                .build();

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet);

        Assert.assertSame(cachedToken, result.orElse(null));
        Mockito.verify(oAuthCache, Mockito.times(1))
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
        verifyAppNotLookedUp();
    }

    @Test
    public void testGetTokenDOFromCacheReadsSigningTenantOfRealm() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN)).thenReturn(cachedToken);
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder(createTokenClaims())
                .claim(OAuthConstants.OIDCClaims.REALM,
                        Collections.singletonMap(OAuthConstants.OIDCClaims.SIGNING_TENANT, OTHER_TENANT_DOMAIN))
                .build();

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet);

        Assert.assertSame(cachedToken, result.orElse(null));
        Mockito.verify(oAuthCache, Mockito.times(1))
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
        verifyAppNotLookedUp();
    }

    @Test
    public void testGetTokenDOFromCacheFindsSuperTenantUserTokenInLoginTenant() throws Exception {

        // A super tenant user of an app in another tenant, validated while the request runs in that tenant: the
        // token is cached in the super tenant, which is the login tenant when tenanted sessions are disabled.
        OAuthCache oAuthCache = mockOAuthCache(OTHER_TENANT_DOMAIN, TENANT_DOMAIN, OTHER_TENANT_DOMAIN);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN)).thenReturn(cachedToken);

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertSame(cachedToken, result.orElse(null));
        Mockito.verify(oAuthCache).getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN);
        Mockito.verify(oAuthCache).getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN);
        verifyAppNotLookedUp();
    }

    @Test
    public void testGetTokenDOFromCacheDoesNotLookUpAppWhenFoundEarlier() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, OTHER_TENANT_DOMAIN);
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), TENANT_DOMAIN))
                .thenReturn(new AccessTokenDO());

        Assert.assertTrue(TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims()).isPresent());
        verifyAppNotLookedUp();
    }

    @Test
    public void testGetTokenDOFromCacheTakesAppTenantFromClaim() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, null);
        AccessTokenDO cachedToken = new AccessTokenDO();
        Mockito.when(oAuthCache.getValueFromCache(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN)).thenReturn(cachedToken);
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder(createTokenClaims())
                .claim(PersistenceConstants.JWTClaim.APP_DOMAIN, OTHER_TENANT_DOMAIN)
                .build();

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, claimsSet);

        Assert.assertSame(cachedToken, result.orElse(null));
        verifyAppNotLookedUp();
    }

    @Test
    public void testGetTokenDOFromCacheWhenCacheDisabled() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, OTHER_TENANT_DOMAIN);
        Mockito.when(oAuthCache.isEnabled()).thenReturn(false);

        Optional<AccessTokenDO> result = TokenMgtUtil.getTokenDOFromCache(JTI, createTokenClaims());

        Assert.assertFalse(result.isPresent());
        Mockito.verify(oAuthCache, Mockito.never())
                .getValueFromCache(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
    }

    @Test
    public void testTokenRevokedIndirectlyByAppEvent() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        InvalidTokenPersistenceService persistenceService = mockInvalidTokenPersistenceService();
        JWTClaimsSet claimsSet = createIssuedTokenClaims();
        Mockito.when(persistenceService.isTokenRevokedForConsumerKey(CLIENT_ID, claimsSet.getIssueTime()))
                .thenReturn(true);

        Assert.assertTrue(TokenMgtUtil.isTokenRevokedIndirectly(claimsSet, createTokenUser(OTHER_TENANT_DOMAIN)));
        // The user event is not checked once the app event is found.
        Mockito.verify(persistenceService, Mockito.never())
                .isTokenRevokedForSubjectEntity(Mockito.anyString(), Mockito.any(Date.class));
        // The token is removed from the cache of the user's tenant, where OAuthCache keeps it.
        Mockito.verify(oAuthCache).clearCacheEntry(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN);
    }

    @Test
    public void testTokenRevokedIndirectlyByUserEvent() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        InvalidTokenPersistenceService persistenceService = mockInvalidTokenPersistenceService();
        JWTClaimsSet claimsSet = createIssuedTokenClaims();
        Mockito.when(persistenceService.isTokenRevokedForSubjectEntity(USER_ID, claimsSet.getIssueTime()))
                .thenReturn(true);

        Assert.assertTrue(TokenMgtUtil.isTokenRevokedIndirectly(claimsSet, createTokenUser(OTHER_TENANT_DOMAIN)));
        Mockito.verify(oAuthCache).clearCacheEntry(new OAuthCacheKey(JTI), OTHER_TENANT_DOMAIN);
    }

    @Test
    public void testTokenNotRevokedIndirectlyWithoutEvents() throws Exception {

        OAuthCache oAuthCache = mockOAuthCache(TENANT_DOMAIN, TENANT_DOMAIN);
        mockInvalidTokenPersistenceService();

        Assert.assertFalse(TokenMgtUtil.isTokenRevokedIndirectly(createIssuedTokenClaims(),
                createTokenUser(OTHER_TENANT_DOMAIN)));
        Mockito.verify(oAuthCache, Mockito.never())
                .clearCacheEntry(Mockito.any(OAuthCacheKey.class), Mockito.anyString());
    }

    private AuthenticatedUser createSessionUser(String userStoreDomain) {

        AuthenticatedUser sessionUser = new AuthenticatedUser();
        sessionUser.setUserName(USER_NAME);
        sessionUser.setTenantDomain(TENANT_DOMAIN);
        sessionUser.setUserStoreDomain(userStoreDomain);
        sessionUser.setFederatedIdPName(IDP_NAME);
        return sessionUser;
    }

    /**
     * Mocks the realm so that the user stores of every tenant search for the user and find no one, as for a
     * federated user who was not provisioned. The entity id is also not a client id.
     */
    private AbstractUserStoreManager mockUserStoreWithoutUser() throws Exception {

        AbstractUserStoreManager userStoreManager = Mockito.mock(AbstractUserStoreManager.class);
        Mockito.when(userStoreManager.getUserNameFromUserID(USER_ID)).thenReturn(null);
        UserRealm userRealm = Mockito.mock(UserRealm.class);
        Mockito.when(userRealm.getUserStoreManager()).thenReturn(userStoreManager);
        TenantManager tenantManager = Mockito.mock(TenantManager.class);
        Mockito.when(tenantManager.getTenantId(TENANT_DOMAIN)).thenReturn(-1234);
        Mockito.when(tenantManager.getTenantId(OTHER_TENANT_DOMAIN)).thenReturn(1);
        RealmService realmService = Mockito.mock(RealmService.class);
        Mockito.when(realmService.getTenantManager()).thenReturn(tenantManager);
        Mockito.when(realmService.getTenantUserRealm(Mockito.anyInt())).thenReturn(userRealm);
        ServiceReferenceHolder.getInstance().setRealmService(realmService);

        PowerMockito.spy(TokenMgtUtil.class);
        PowerMockito.doReturn(Optional.empty()).when(TokenMgtUtil.class, "getOAuthApp", USER_ID);
        return userStoreManager;
    }

    /**
     * Mocks an enabled OAuthCache with no entries, the tenant of the request and the tenant of the OAuth app. The
     * login tenant is the super tenant, as when tenanted sessions are disabled.
     */
    private OAuthCache mockOAuthCache(String requestTenantDomain, String appTenantDomain) throws Exception {

        return mockOAuthCache(requestTenantDomain, TENANT_DOMAIN, appTenantDomain);
    }

    /**
     * Mocks an enabled OAuthCache with no entries, the tenant of the request, the login tenant and the tenant of the
     * OAuth app.
     */
    private OAuthCache mockOAuthCache(String requestTenantDomain, String loginTenantDomain, String appTenantDomain)
            throws Exception {

        OAuthCache oAuthCache = Mockito.mock(OAuthCache.class);
        Mockito.when(oAuthCache.isEnabled()).thenReturn(true);
        // OAuthCache cannot be prepared by PowerMock, so the mock is set as its singleton instance.
        Whitebox.setInternalState(OAuthCache.class, "instance", oAuthCache);
        PowerMockito.mockStatic(OAuth2Util.class);
        PowerMockito.when(OAuth2Util.getTenantDomainOfOauthApp(CLIENT_ID)).thenReturn(appTenantDomain);
        PowerMockito.spy(TokenMgtUtil.class);
        PowerMockito.doReturn(requestTenantDomain).when(TokenMgtUtil.class, "getTenantDomain");
        PowerMockito.doReturn(loginTenantDomain).when(TokenMgtUtil.class, "getLoginTenantDomain");
        return oAuthCache;
    }

    private void verifyAppNotLookedUp() throws Exception {

        PowerMockito.verifyStatic(OAuth2Util.class, Mockito.never());
        OAuth2Util.getTenantDomainOfOauthApp(Mockito.anyString());
    }

    /**
     * Mocks the store of revocation events with no events, and the cache clearing of OAuthUtil.
     */
    private InvalidTokenPersistenceService mockInvalidTokenPersistenceService() {

        InvalidTokenPersistenceService persistenceService = Mockito.mock(InvalidTokenPersistenceService.class);
        ServiceReferenceHolder.getInstance().setInvalidTokenPersistenceService(persistenceService);
        PowerMockito.mockStatic(OAuthUtil.class);
        return persistenceService;
    }

    private JWTClaimsSet createIssuedTokenClaims() {

        return new JWTClaimsSet.Builder(createTokenClaims())
                .issueTime(new Date(System.currentTimeMillis() - 60_000L))
                .build();
    }

    private AuthenticatedUser createTokenUser(String tenantDomain) {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName(USER_NAME);
        user.setUserId(USER_ID);
        user.setTenantDomain(tenantDomain);
        return user;
    }

    private JWTClaimsSet createTokenClaims() {

        return new JWTClaimsSet.Builder()
                .jwtID(JTI)
                .subject(USER_ID)
                .claim(PersistenceConstants.JWTClaim.AUTHORIZATION_PARTY, CLIENT_ID)
                .claim(OAuth2Constants.ENTITY_ID, USER_ID)
                .build();
    }

    private JWTClaimsSet createFederatedUserClaims(String appTenantDomain, String userTenantDomain) {

        return new JWTClaimsSet.Builder()
                .subject(USER_ID)
                .claim(PersistenceConstants.JWTClaim.AUTHORIZATION_PARTY, CLIENT_ID)
                .claim(PersistenceConstants.JWTClaim.APP_DOMAIN, appTenantDomain)
                .claim(PersistenceConstants.JWTClaim.USER_DOMAIN, userTenantDomain)
                .claim(OAuth2Constants.ENTITY_ID, USER_ID)
                .claim(OAuth2Constants.IS_FEDERATED, true)
                .build();
    }
}
