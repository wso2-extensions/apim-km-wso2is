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

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PowerMockIgnore;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.junit4.PowerMockRunner;
import org.powermock.reflect.Whitebox;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.tokenprocessor.RefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.is.key.manager.tokenpersistence.PersistenceConstants;
import org.wso2.is.key.manager.tokenpersistence.internal.ServiceReferenceHolder;
import org.wso2.is.key.manager.tokenpersistence.model.InvalidTokenPersistenceService;
import org.wso2.is.key.manager.tokenpersistence.utils.TokenMgtUtil;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests the refresh token lock of {@link InMemoryRefreshTokenGrantProcessor} used when token persistence is disabled.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({TokenMgtUtil.class, OAuthServerConfiguration.class})
@PowerMockIgnore({"javax.management.*", "javax.xml.*", "org.xml.*", "org.w3c.*"})
public class InMemoryRefreshTokenGrantProcessorTest {

    private static final String CLIENT_ID = "test-client-id";
    private static final String REFRESH_TOKEN_JTI = "refresh-token-jti";
    private static final long ISSUED_TIME = 1700000000000L;
    private static final long VALIDITY = 86400000L;

    private InvalidTokenPersistenceService invalidTokenPersistenceService;
    private InvalidTokenPersistenceService originalInvalidTokenPersistenceService;
    private OAuthServerConfiguration oAuthServerConfiguration;
    private OAuthAppDO oAuthAppDO;
    private InMemoryRefreshTokenGrantProcessor processor;

    @Before
    public void setUp() throws Exception {

        invalidTokenPersistenceService = Mockito.mock(InvalidTokenPersistenceService.class);
        originalInvalidTokenPersistenceService =
                ServiceReferenceHolder.getInstance().getInvalidTokenPersistenceService();
        ServiceReferenceHolder.getInstance().setInvalidTokenPersistenceService(invalidTokenPersistenceService);

        oAuthAppDO = new OAuthAppDO();
        PowerMockito.mockStatic(TokenMgtUtil.class);
        when(TokenMgtUtil.getOAuthApp(CLIENT_ID)).thenReturn(Optional.of(oAuthAppDO));
        PowerMockito.mockStatic(OAuthServerConfiguration.class);
        oAuthServerConfiguration = Mockito.mock(OAuthServerConfiguration.class);
        when(OAuthServerConfiguration.getInstance()).thenReturn(oAuthServerConfiguration);
        when(oAuthServerConfiguration.isRefreshTokenRenewalEnabled()).thenReturn(true);

        processor = new InMemoryRefreshTokenGrantProcessor();
    }

    @After
    public void tearDown() {

        ServiceReferenceHolder.getInstance().setInvalidTokenPersistenceService(originalInvalidTokenPersistenceService);
    }

    @Test
    public void testLockRefreshTokenAddsInvalidTokenWithDeterministicId() throws Exception {

        when(invalidTokenPersistenceService.addInvalidTokenIfAbsent(anyString(), anyString(), anyString(), anyLong()))
                .thenReturn(true);
        OAuthTokenReqMessageContext msgCtx = buildMessageContext();

        Assert.assertTrue(processor.lockRefreshToken(msgCtx, buildValidationBean(REFRESH_TOKEN_JTI), null));

        String expectedLockId = UUID.nameUUIDFromBytes(("refresh-token-lock:" + CLIENT_ID + ":" + REFRESH_TOKEN_JTI)
                .getBytes(StandardCharsets.UTF_8)).toString();
        verify(invalidTokenPersistenceService).addInvalidTokenIfAbsent(expectedLockId, REFRESH_TOKEN_JTI, CLIENT_ID,
                ISSUED_TIME + VALIDITY);
        Assert.assertEquals(expectedLockId,
                msgCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID));
    }

    @Test
    public void testLockIdIsSameForSameRefreshTokenOnly() throws Exception {

        when(invalidTokenPersistenceService.addInvalidTokenIfAbsent(anyString(), anyString(), anyString(), anyLong()))
                .thenReturn(true);
        OAuthTokenReqMessageContext firstCtx = buildMessageContext();
        OAuthTokenReqMessageContext secondCtx = buildMessageContext();
        OAuthTokenReqMessageContext otherTokenCtx = buildMessageContext();

        processor.lockRefreshToken(firstCtx, buildValidationBean(REFRESH_TOKEN_JTI), null);
        processor.lockRefreshToken(secondCtx, buildValidationBean(REFRESH_TOKEN_JTI), null);
        processor.lockRefreshToken(otherTokenCtx, buildValidationBean("other-refresh-token-jti"), null);

        Object firstLockId = firstCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID);
        Assert.assertEquals(firstLockId,
                secondCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID));
        Assert.assertNotEquals(firstLockId,
                otherTokenCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID));
    }

    @Test
    public void testLockRefreshTokenRejectedWhenAlreadyLocked() throws Exception {

        when(invalidTokenPersistenceService.addInvalidTokenIfAbsent(anyString(), anyString(), anyString(), anyLong()))
                .thenReturn(false);
        OAuthTokenReqMessageContext msgCtx = buildMessageContext();

        Assert.assertFalse(processor.lockRefreshToken(msgCtx, buildValidationBean(REFRESH_TOKEN_JTI), null));
        Assert.assertNull(msgCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID));
    }

    @Test
    public void testLockSkippedWhenAppDisablesRefreshTokenRenewal() throws Exception {

        oAuthAppDO.setRenewRefreshTokenEnabled("false");
        OAuthTokenReqMessageContext msgCtx = buildMessageContext();

        Assert.assertTrue(processor.lockRefreshToken(msgCtx, buildValidationBean(REFRESH_TOKEN_JTI), null));
        verify(invalidTokenPersistenceService, never()).addInvalidTokenIfAbsent(anyString(), anyString(),
                anyString(), anyLong());
        Assert.assertNull(msgCtx.getProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID));
    }

    @Test
    public void testLockSkippedWhenRefreshTokenRenewalDisabledGlobally() throws Exception {

        when(oAuthServerConfiguration.isRefreshTokenRenewalEnabled()).thenReturn(false);

        Assert.assertTrue(processor.lockRefreshToken(buildMessageContext(), buildValidationBean(REFRESH_TOKEN_JTI),
                null));
        verify(invalidTokenPersistenceService, never()).addInvalidTokenIfAbsent(anyString(), anyString(),
                anyString(), anyLong());
    }

    @Test(expected = IdentityOAuth2Exception.class)
    public void testLockFailsWhenAppNotFound() throws Exception {

        when(TokenMgtUtil.getOAuthApp(CLIENT_ID)).thenReturn(Optional.empty());

        processor.lockRefreshToken(buildMessageContext(), buildValidationBean(REFRESH_TOKEN_JTI), null);
    }

    @Test
    public void testUnlockRefreshTokenRemovesLock() throws Exception {

        OAuthTokenReqMessageContext msgCtx = buildMessageContext();
        msgCtx.addProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID, "lock-id");

        processor.unlockRefreshToken(msgCtx, buildValidationBean(REFRESH_TOKEN_JTI), null);

        verify(invalidTokenPersistenceService).removeInvalidToken("lock-id");
    }

    @Test
    public void testUnlockRefreshTokenDoesNothingWithoutLock() throws Exception {

        processor.unlockRefreshToken(buildMessageContext(), buildValidationBean(REFRESH_TOKEN_JTI), null);

        verify(invalidTokenPersistenceService, never()).removeInvalidToken(anyString());
    }

    @Test
    public void testUnlockRefreshTokenSwallowsError() throws Exception {

        OAuthTokenReqMessageContext msgCtx = buildMessageContext();
        msgCtx.addProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID, "lock-id");
        Mockito.doThrow(new IdentityOAuth2Exception("db error")).when(invalidTokenPersistenceService)
                .removeInvalidToken("lock-id");

        processor.unlockRefreshToken(msgCtx, buildValidationBean(REFRESH_TOKEN_JTI), null);

        verify(invalidTokenPersistenceService).removeInvalidToken("lock-id");
    }

    @Test
    public void testPersistNewTokenDoesNotInvalidateAgainWhenLocked() throws Exception {

        OAuthTokenReqMessageContext msgCtx = buildMessageContext();
        msgCtx.addProperty(PersistenceConstants.PREV_ACCESS_TOKEN, buildValidationBean(REFRESH_TOKEN_JTI));
        msgCtx.addProperty(InMemoryRefreshTokenGrantProcessor.REFRESH_TOKEN_LOCK_ID, "lock-id");

        processor.persistNewToken(msgCtx, new AccessTokenDO(), null, CLIENT_ID);

        verify(invalidTokenPersistenceService, never()).addInvalidToken(anyString(), anyString(), anyLong());
    }

    @Test
    public void testPersistNewTokenInvalidatesOldTokenWhenNotLocked() throws Exception {

        OAuthTokenReqMessageContext msgCtx = buildMessageContext();
        msgCtx.addProperty(PersistenceConstants.PREV_ACCESS_TOKEN, buildValidationBean(REFRESH_TOKEN_JTI));

        processor.persistNewToken(msgCtx, new AccessTokenDO(), null, CLIENT_ID);

        verify(invalidTokenPersistenceService).addInvalidToken(REFRESH_TOKEN_JTI, CLIENT_ID, ISSUED_TIME + VALIDITY);
    }

    @Test
    public void testPersistedRefreshTokenUsesAccessTokenLock() throws Exception {

        RefreshTokenGrantProcessor persistedProcessor = Mockito.mock(RefreshTokenGrantProcessor.class);
        Whitebox.setInternalState(processor, "persistedRefreshTokenGrantProcessor", persistedProcessor);
        when(persistedProcessor.lockRefreshToken(any(), any(), any())).thenReturn(false);
        OAuthTokenReqMessageContext msgCtx = buildMessageContext();
        RefreshTokenValidationDataDO validationBean = buildValidationBean(REFRESH_TOKEN_JTI);
        validationBean.addProperty(PersistenceConstants.IS_PERSISTED, true);

        Assert.assertFalse(processor.lockRefreshToken(msgCtx, validationBean, "PRIMARY"));
        processor.unlockRefreshToken(msgCtx, validationBean, "PRIMARY");

        verify(persistedProcessor).lockRefreshToken(msgCtx, validationBean, "PRIMARY");
        verify(persistedProcessor).unlockRefreshToken(msgCtx, validationBean, "PRIMARY");
        verify(invalidTokenPersistenceService, never()).addInvalidTokenIfAbsent(anyString(), anyString(),
                anyString(), anyLong());
        verify(invalidTokenPersistenceService, never()).removeInvalidToken(eq("lock-id"));
    }

    private OAuthTokenReqMessageContext buildMessageContext() {

        OAuth2AccessTokenReqDTO tokenReq = new OAuth2AccessTokenReqDTO();
        tokenReq.setClientId(CLIENT_ID);
        return new OAuthTokenReqMessageContext(tokenReq);
    }

    private RefreshTokenValidationDataDO buildValidationBean(String refreshTokenJti) {

        RefreshTokenValidationDataDO validationBean = new RefreshTokenValidationDataDO();
        validationBean.setRefreshToken(refreshTokenJti);
        validationBean.setTokenId("token-id");
        validationBean.setIssuedTime(new Timestamp(ISSUED_TIME));
        validationBean.setValidityPeriodInMillis(VALIDITY);
        return validationBean;
    }
}
