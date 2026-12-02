/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  WSO2 LLC. licenses this file to you under the Apache License,
 *  Version 2.0 (the "License"); you may not use this file except
 *  in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.wso2.is.key.manager.tokenpersistence.utils;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PowerMockIgnore;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.core.classloader.annotations.SuppressStaticInitializationFor;
import org.powermock.modules.junit4.PowerMockRunner;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserSessionException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.store.UserSessionStore;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.util.JWTUtils;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;

/**
 * This class tests the TokenMgtUtil class for resolving federated users from the user session store, and for
 * validating JWT signatures with and without resolving the signing key by the 'kid' of the JWT.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({UserSessionStore.class, JWTUtils.class, OAuth2Util.class})
@PowerMockIgnore("org.wso2.is.key.manager.tokenpersistence.utils.PublicKeyCertificate")
@SuppressStaticInitializationFor("org.wso2.carbon.identity.oauth2.util.OAuth2Util")
public class TokenMgtUtilTest {

    private static final String USER_ID = "4b4414e1-916b-4475-aaee-6b0751c29ff6";
    private static final String USER_NAME = "user1@example.com";
    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String IDP_NAME = "TestIdP";

    private static RSAKey previousKey;
    private static RSAKey currentKey;
    private static X509Certificate previousCertificate;
    private static X509Certificate currentCertificate;

    private UserSessionStore userSessionStore;

    @BeforeClass
    public static void generateKeys() throws Exception {

        previousKey = new RSAKeyGenerator(2048).generate();
        currentKey = new RSAKeyGenerator(2048).generate();
        previousCertificate = new PublicKeyCertificate(previousKey.toRSAPublicKey());
        currentCertificate = new PublicKeyCertificate(currentKey.toRSAPublicKey());
    }

    @Before
    public void init() {

        userSessionStore = Mockito.mock(UserSessionStore.class);
        PowerMockito.mockStatic(UserSessionStore.class);
        PowerMockito.when(UserSessionStore.getInstance()).thenReturn(userSessionStore);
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

    @Test
    public void testValidateJWTSignatureRejectsPreviousKeyTokenWhenResolvingByKIDIsDisabled() throws Exception {

        mockSignatureValidation(false, previousCertificate, null);
        SignedJWT signedJWT = buildSignedJWT(previousKey, "previous-kid");

        try {
            TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
            Assert.fail("Default behaviour: a token signed by a previous key should fail signature validation.");
        } catch (IdentityOAuth2Exception e) {
            Assert.assertEquals("Invalid signature.", e.getMessage());
        }
        PowerMockito.verifyStatic(OAuth2Util.class, Mockito.never());
        OAuth2Util.resolveSigningCertificateByKID(any(), any(), any());
    }

    @Test
    public void testValidateJWTSignatureAcceptsCurrentKeyTokenWhenResolvingByKIDIsDisabled() throws Exception {

        mockSignatureValidation(false, null, null);
        SignedJWT signedJWT = buildSignedJWT(currentKey, "current-kid");

        TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
    }

    @Test
    public void testValidateJWTSignatureAcceptsPreviousKeyTokenWhenResolvingByKIDIsEnabled() throws Exception {

        mockSignatureValidation(true, previousCertificate, null);
        SignedJWT signedJWT = buildSignedJWT(previousKey, "previous-kid");

        TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
        PowerMockito.verifyStatic(OAuth2Util.class);
        OAuth2Util.resolveSigningCertificateByKID(any(JWSHeader.class), Mockito.eq(TENANT_DOMAIN), Mockito.isNull());
    }

    @Test
    public void testValidateJWTSignatureFallsBackWhenNoKeyMatchesKID() throws Exception {

        mockSignatureValidation(true, null, null);
        SignedJWT signedJWT = buildSignedJWT(currentKey, "unknown-kid");

        TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
    }

    @Test
    public void testValidateJWTSignatureDoesNotFallBackWhenKIDMatchesAnotherKey() throws Exception {

        // Signed by the current key, but the kid resolves to the previous key. The certificate resolved by the kid is
        // used alone, without falling back to the default certificate.
        mockSignatureValidation(true, previousCertificate, null);
        SignedJWT signedJWT = buildSignedJWT(currentKey, "previous-kid");

        try {
            TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
            Assert.fail("A token whose kid resolves to another key should fail signature validation.");
        } catch (IdentityOAuth2Exception e) {
            Assert.assertEquals("Invalid signature.", e.getMessage());
        }
    }

    @Test
    public void testValidateJWTSignatureKeepsRealmCertificateOrderWhenNoKeyMatchesKID() throws Exception {

        // No key entry matches the kid, so the certificate from the realm claim is used before the IdP certificate.
        mockSignatureValidation(true, null, previousCertificate);
        SignedJWT signedJWT = buildSignedJWT(previousKey, "unknown-kid");

        TokenMgtUtil.validateJWTSignature(signedJWT, signedJWT.getJWTClaimsSet(), null);
    }

    /**
     * Mock the signature validation dependencies. The resident IdP certificate is the current key's certificate.
     *
     * @param resolveByKID          Value of the 'OAuth.ResolveSigningKeyByKID' configuration.
     * @param certificateByKID      Certificate resolved by the kid, or null if no key entry matches.
     * @param certificateFromRealm  Certificate resolved from the realm claim, or null if not available.
     */
    private void mockSignatureValidation(boolean resolveByKID, Certificate certificateByKID,
                                         X509Certificate certificateFromRealm) throws Exception {
        PowerMockito.mockStatic(OAuth2Util.class);
        PowerMockito.when(OAuth2Util.isResolveSigningKeyByKIDEnabled()).thenReturn(resolveByKID);
        PowerMockito.when(OAuth2Util.resolveSigningCertificateByKID(any(JWSHeader.class), anyString(), any()))
                .thenReturn(certificateByKID);

        IdentityProvider residentIdP = Mockito.mock(IdentityProvider.class);
        PowerMockito.spy(JWTUtils.class);
        PowerMockito.doReturn(residentIdP).when(JWTUtils.class, "getResidentIDPForIssuer", any(), anyString());
        PowerMockito.doReturn(Optional.ofNullable(certificateFromRealm)).when(JWTUtils.class,
                "getCertificateFromClaims", any());
        PowerMockito.doReturn(currentCertificate).when(JWTUtils.class, "resolveSignerCertificate",
                any(IdentityProvider.class));
    }

    private SignedJWT buildSignedJWT(RSAKey signingKey, String kid) throws Exception {

        Map<String, String> realm = new HashMap<>();
        realm.put("signing_tenant", TENANT_DOMAIN);
        long now = System.currentTimeMillis();
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .issuer("https://localhost:9443/oauth2/token")
                .subject(USER_NAME)
                .audience(Collections.singletonList("client-id"))
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date(now))
                .expirationTime(new Date(now + 3600 * 1000L))
                .claim("realm", realm)
                .build();
        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claimsSet);
        signedJWT.sign(new RSASSASigner(signingKey));
        return signedJWT;
    }
}
