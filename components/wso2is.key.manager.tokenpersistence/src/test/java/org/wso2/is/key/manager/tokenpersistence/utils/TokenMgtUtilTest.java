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
import org.powermock.modules.junit4.PowerMockRunner;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserSessionException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.store.UserSessionStore;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.user.core.UserRealm;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.is.key.manager.tokenpersistence.PersistenceConstants;
import org.wso2.is.key.manager.tokenpersistence.internal.ServiceReferenceHolder;

import java.util.Optional;

/**
 * This class tests the TokenMgtUtil class for resolving federated users from the user session store.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({UserSessionStore.class, TokenMgtUtil.class})
public class TokenMgtUtilTest {

    private static final String USER_ID = "4b4414e1-916b-4475-aaee-6b0751c29ff6";
    private static final String USER_NAME = "user1@example.com";
    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String OTHER_TENANT_DOMAIN = "example.com";
    private static final String IDP_NAME = "TestIdP";
    private static final String CLIENT_ID = "testClientId";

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
