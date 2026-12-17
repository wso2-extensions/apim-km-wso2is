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

package org.wso2.is.key.manager.tokenpersistence.dao;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PowerMockIgnore;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.junit4.PowerMockRunner;
import org.wso2.carbon.identity.core.util.IdentityDatabaseUtil;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests the refresh token lock operations of {@link DBInvalidTokenPersistence}.
 */
@RunWith(PowerMockRunner.class)
@PrepareForTest({IdentityDatabaseUtil.class})
@PowerMockIgnore({"javax.management.*", "javax.xml.*", "org.xml.*", "org.w3c.*"})
public class DBInvalidTokenPersistenceTest {

    private Connection connection;
    private PreparedStatement preparedStatement;

    @Before
    public void setUp() throws Exception {

        connection = Mockito.mock(Connection.class);
        preparedStatement = Mockito.mock(PreparedStatement.class);
        PowerMockito.mockStatic(IdentityDatabaseUtil.class);
        when(IdentityDatabaseUtil.getDBConnection(anyBoolean())).thenReturn(connection);
        when(connection.prepareStatement(any(String.class))).thenReturn(preparedStatement);
    }

    @Test
    public void testAddInvalidTokenIfAbsentAddsEntry() throws Exception {

        Assert.assertTrue(DBInvalidTokenPersistence.getInstance()
                .addInvalidTokenIfAbsent("lock-id", "jti", "client-id", 1700000000000L));

        verify(connection).prepareStatement(SQLQueries.INSERT_INVALID_TOKEN);
        verify(preparedStatement).setString(1, "lock-id");
        verify(preparedStatement).setString(2, "jti");
        verify(preparedStatement).setString(3, "client-id");
        verify(preparedStatement).executeUpdate();
        PowerMockito.verifyStatic(IdentityDatabaseUtil.class);
        IdentityDatabaseUtil.commitTransaction(connection);
    }

    @Test
    public void testAddInvalidTokenIfAbsentReturnsFalseOnDuplicateId() throws Exception {

        when(preparedStatement.executeUpdate()).thenThrow(new SQLIntegrityConstraintViolationException("duplicate"));

        Assert.assertFalse(DBInvalidTokenPersistence.getInstance()
                .addInvalidTokenIfAbsent("lock-id", "jti", "client-id", 1700000000000L));
        PowerMockito.verifyStatic(IdentityDatabaseUtil.class);
        IdentityDatabaseUtil.rollbackTransaction(connection);
    }

    @Test
    public void testAddInvalidTokenIfAbsentReturnsFalseOnUniqueViolationSqlState() throws Exception {

        // For example, PostgreSQL reports a duplicate primary key with SQL state 23505.
        when(preparedStatement.executeUpdate()).thenThrow(new SQLException("duplicate key", "23505"));

        Assert.assertFalse(DBInvalidTokenPersistence.getInstance()
                .addInvalidTokenIfAbsent("lock-id", "jti", "client-id", 1700000000000L));
    }

    @Test(expected = IdentityOAuth2Exception.class)
    public void testAddInvalidTokenIfAbsentFailsOnOtherErrors() throws Exception {

        when(preparedStatement.executeUpdate()).thenThrow(new SQLException("connection lost", "08006"));

        DBInvalidTokenPersistence.getInstance().addInvalidTokenIfAbsent("lock-id", "jti", "client-id",
                1700000000000L);
    }

    @Test
    public void testRemoveInvalidToken() throws Exception {

        DBInvalidTokenPersistence.getInstance().removeInvalidToken("lock-id");

        verify(connection).prepareStatement(SQLQueries.DELETE_INVALID_TOKEN);
        verify(preparedStatement).setString(1, "lock-id");
        verify(preparedStatement).executeUpdate();
        verify(preparedStatement, never()).setString(anyInt(), Mockito.eq("jti"));
    }
}
