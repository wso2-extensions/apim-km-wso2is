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

package org.wso2.is7.client;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.wso2.carbon.apimgt.api.APIManagementException;
import org.wso2.carbon.apimgt.api.model.ConfigurationDto;
import org.wso2.carbon.apimgt.api.model.Scope;
import org.wso2.carbon.apimgt.impl.kmclient.KeyManagerClientException;
import org.wso2.is7.client.model.WSO2IS7APIResourceManagementClient;
import org.wso2.is7.client.model.WSO2IS7PatchRoleOperationInfo;
import org.wso2.is7.client.model.WSO2IS7RoleInfo;
import org.wso2.is7.client.model.WSO2IS7SCIMRolesClient;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests that WSO2IS7KeyManager pages through the WSO2 IS7 role search results.
 */
public class WSO2IS7KeyManagerRoleSearchTest {

    private static final String SCOPE = "test_scope";
    private static final String OTHER_SCOPE = "other_scope";
    private static final int TOTAL_ROLES = 114;

    private WSO2IS7KeyManager keyManager;
    private WSO2IS7SCIMRolesClient rolesClient;

    @BeforeClass
    public static void setUpLogging() {
        // Keep the fallback pax-logging logger at INFO, as debug logging fails outside OSGi.
        System.setProperty("org.ops4j.pax.logging.DefaultServiceLog.level", "INFO");
    }

    @Before
    public void setUp() throws Exception {
        // A mock that calls real methods avoids the field initializers, which need a running server.
        keyManager = mock(WSO2IS7KeyManager.class, CALLS_REAL_METHODS);
        rolesClient = mock(WSO2IS7SCIMRolesClient.class);
        setField("wso2IS7SCIMRolesClient", rolesClient);
    }

    @Test
    public void testSearchRolesReadsAllPages() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true));

        JsonArray roles = searchRoles(null);

        assertEquals(TOTAL_ROLES, roles.size());
        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(2)).searchRoles(payloads.capture());
        assertEquals(1, payloads.getAllValues().get(0).get("startIndex").getAsInt());
        assertEquals(101, payloads.getAllValues().get(1).get("startIndex").getAsInt());
        assertEquals(100, payloads.getAllValues().get(1).get("count").getAsInt());
    }

    @Test
    public void testSearchRolesRequestsOnlyNeededAttributes() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true));

        searchRoles(null);
        searchRoles("displayName eq testrole005");

        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(3)).searchRoles(payloads.capture());
        JsonArray expected = new JsonArray();
        expected.add("displayName");
        expected.add("permissions");
        for (JsonObject payload : payloads.getAllValues()) {
            assertEquals(expected, payload.getAsJsonArray("attributes"));
        }
    }

    @Test
    public void testSearchRolesWithoutResourcesReturnsEmptyArray() throws Exception {
        JsonObject response = new JsonObject();
        response.addProperty("totalResults", 0);
        when(rolesClient.searchRoles(any(JsonObject.class))).thenReturn(response);

        JsonArray roles = searchRoles(null);

        assertEquals(0, roles.size());
    }

    @Test
    public void testSearchRolesWithoutTotalResultsStopsOnShortPage() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, false));

        JsonArray roles = searchRoles(null);

        assertEquals(TOTAL_ROLES, roles.size());
        verify(rolesClient, times(2)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testSearchRolesStopsOnEmptyPageWhenTotalResultsIsOverstated() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(invocation -> {
            JsonObject response = pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true);
            response.addProperty("totalResults", 500);
            return response;
        });

        JsonArray roles = searchRoles(null);

        assertEquals(TOTAL_ROLES, roles.size());
        verify(rolesClient, times(3)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testFilteredSearchReturnsSingleRole() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true));

        JsonArray roles = searchRoles("displayName eq testrole005");

        assertEquals(1, roles.size());
        assertEquals("testrole005", roles.get(0).getAsJsonObject().get("displayName").getAsString());
        verify(rolesClient, times(1)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testSearchRolesWithNullResponseReturnsEmptyArray() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenReturn(null);

        JsonArray roles = searchRoles(null);

        assertEquals(0, roles.size());
        verify(rolesClient, times(1)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testSearchRolesWithNonArrayResourcesReturnsEmptyArray() throws Exception {
        JsonObject response = new JsonObject();
        response.addProperty("totalResults", 1);
        response.addProperty("Resources", "unexpected");
        when(rolesClient.searchRoles(any(JsonObject.class))).thenReturn(response);

        JsonArray roles = searchRoles(null);

        assertEquals(0, roles.size());
    }

    @Test
    public void testSearchRolesWithExactlyOneFullPageMakesSingleRequest() throws Exception {
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), 100, true));

        JsonArray roles = searchRoles(null);

        assertEquals(100, roles.size());
        verify(rolesClient, times(1)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testSearchRolesAdvancesByReturnedPageSizeWhenServerCapsCount() throws Exception {
        // Server returns at most 50 roles per page even though the connector asks for 100.
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(invocation -> {
            JsonObject payload = invocation.getArgument(0);
            JsonObject capped = payload.deepCopy();
            capped.addProperty("count", 50);
            return pagedResponse(capped, TOTAL_ROLES, true);
        });

        JsonArray roles = searchRoles(null);

        assertEquals(TOTAL_ROLES, roles.size());
        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(3)).searchRoles(payloads.capture());
        assertEquals(51, payloads.getAllValues().get(1).get("startIndex").getAsInt());
        assertEquals(101, payloads.getAllValues().get(2).get("startIndex").getAsInt());
    }

    @Test
    public void testUpdateScopeRemovesBindingOfRoleBeyondFirstPage() throws Exception {
        setField("enableRoleCreation", true);
        WSO2IS7APIResourceManagementClient apiResourceClient = mock(WSO2IS7APIResourceManagementClient.class);
        JsonObject apiResources = new JsonObject();
        apiResources.add("apiResources", new JsonArray());
        when(apiResourceClient.getAPIResources(any())).thenReturn(apiResources);
        setField("wso2IS7APIResourceManagementClient", apiResourceClient);
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true));
        WSO2IS7RoleInfo oldRole = new WSO2IS7RoleInfo();
        oldRole.setId("id-testrole005");
        oldRole.setPermissions(Collections.singletonList(Collections.singletonMap("value", SCOPE)));
        when(rolesClient.getRole("id-testrole005")).thenReturn(oldRole);

        Scope scope = new Scope();
        scope.setKey(SCOPE);
        scope.setName(SCOPE);
        scope.setRoles("Internal/testrole110");
        keyManager.updateScope(scope);

        ArgumentCaptor<WSO2IS7PatchRoleOperationInfo> patch =
                ArgumentCaptor.forClass(WSO2IS7PatchRoleOperationInfo.class);
        verify(rolesClient).patchRole(eq("id-testrole005"), patch.capture());
        assertTrue(patch.getValue().getOperations().get(0).getValue().getPermissions().isEmpty());
        verify(rolesClient, never()).patchRole(eq("id-testrole110"), any());
    }

    @Test
    public void testGetScopeByNameIncludesRoleBeyondFirstPage() throws Exception {
        useScopeResource();

        Scope scope = keyManager.getScopeByName(SCOPE);

        assertEquals("Internal/testrole110,Internal/testrole005", scope.getRoles());
        verify(rolesClient, times(2)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testGetAllScopesWithRolesOmittedReturnsScopesWithoutSearchingRoles() throws Exception {
        useScopeResource();
        setField("omitRolesInScopeList", true);

        Map<String, Scope> scopes = keyManager.getAllScopes();

        assertEquals(1, scopes.size());
        assertEquals(SCOPE, scopes.get(SCOPE).getKey());
        assertEquals("test", scopes.get(SCOPE).getDescription());
        assertNull(scopes.get(SCOPE).getRoles());
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testGetScopeByNameForMissingScopeDoesNotSearchRoles() throws Exception {
        useScopeResource();

        assertNull(keyManager.getScopeByName("missing_scope"));
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testValidateScopesReadsRolesOnceForAllScopes() throws Exception {
        useScopeResource(OTHER_SCOPE);
        Scope first = localScope(SCOPE, null);
        Scope second = localScope(OTHER_SCOPE, null);

        keyManager.validateScopes(new LinkedHashSet<>(Arrays.asList(first, second)));

        assertEquals("Internal/testrole110,Internal/testrole005", first.getRoles());
        assertEquals(OTHER_SCOPE + "-display", second.getName());
        assertEquals("", second.getRoles());
        // One full role read (2 pages) for the whole set, instead of one per scope.
        verify(rolesClient, times(2)).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testValidateScopesMatchesGetScopeByName() throws Exception {
        useScopeResource();
        Scope expected = keyManager.getScopeByName(SCOPE);
        Scope scope = localScope(SCOPE, null);

        keyManager.validateScopes(Collections.singleton(scope));

        assertEquals(expected.getName(), scope.getName());
        assertEquals(expected.getDescription(), scope.getDescription());
        assertEquals(expected.getRoles(), scope.getRoles());
    }

    @Test(expected = APIManagementException.class)
    public void testValidateScopesWithMissingScopeThrows() throws Exception {
        useScopeResource();

        keyManager.validateScopes(Collections.singleton(localScope("missing_scope", null)));
    }

    @Test
    public void testValidateScopesWithNoScopesMakesNoCalls() throws Exception {
        useScopeResource();

        keyManager.validateScopes(Collections.emptySet());

        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testUpdateResourceScopesRemovesBindingOfRoleBeyondFirstPage() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        stubRole("testrole005", SCOPE);
        stubRole("testrole110", SCOPE);

        keyManager.updateResourceScopes(null, Collections.singleton(SCOPE),
                Collections.singleton(localScope(SCOPE, "Internal/testrole110")),
                Collections.emptySet(), Collections.emptySet());

        ArgumentCaptor<WSO2IS7PatchRoleOperationInfo> patch =
                ArgumentCaptor.forClass(WSO2IS7PatchRoleOperationInfo.class);
        verify(rolesClient).patchRole(eq("id-testrole005"), patch.capture());
        assertTrue(patch.getValue().getOperations().get(0).getValue().getPermissions().isEmpty());
        verify(rolesClient, never()).patchRole(eq("id-testrole110"), any());
    }

    @Test
    public void testUpdateResourceScopesByIdRemovesBindingOfRoleBeyondFirstPage() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        setField("manageScopesById", true);
        stubRole("testrole005", SCOPE);
        stubRole("testrole110", SCOPE);

        keyManager.updateResourceScopes(null, Collections.singleton(SCOPE),
                Collections.singleton(localScope(SCOPE, "Internal/testrole110")),
                Collections.emptySet(), Collections.emptySet());

        Field field = WSO2IS7KeyManager.class.getDeclaredField("wso2IS7APIResourceManagementClient");
        field.setAccessible(true);
        WSO2IS7APIResourceManagementClient apiResourceClient =
                (WSO2IS7APIResourceManagementClient) field.get(keyManager);
        verify(apiResourceClient).patchAPIResourceScopeById(eq("resource-id"), eq("scope-id"), any());
        ArgumentCaptor<WSO2IS7PatchRoleOperationInfo> patch =
                ArgumentCaptor.forClass(WSO2IS7PatchRoleOperationInfo.class);
        verify(rolesClient).patchRole(eq("id-testrole005"), patch.capture());
        assertTrue(patch.getValue().getOperations().get(0).getValue().getPermissions().isEmpty());
        verify(rolesClient, never()).patchRole(eq("id-testrole110"), any());
    }

    @Test
    public void testUpdateResourceScopesKeepsRequestedRoleBeyondFirstPage() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        stubRole("testrole005", SCOPE);
        stubRole("testrole110", SCOPE);

        keyManager.updateResourceScopes(null, Collections.singleton(SCOPE),
                Collections.singleton(localScope(SCOPE, "Internal/testrole005")),
                Collections.emptySet(), Collections.emptySet());

        ArgumentCaptor<WSO2IS7PatchRoleOperationInfo> patch =
                ArgumentCaptor.forClass(WSO2IS7PatchRoleOperationInfo.class);
        verify(rolesClient).patchRole(eq("id-testrole110"), patch.capture());
        assertTrue(patch.getValue().getOperations().get(0).getValue().getPermissions().isEmpty());
        verify(rolesClient, never()).patchRole(eq("id-testrole005"), any());
    }

    @Test
    public void testRegisterScopeBindsRoleBeyondFirstPage() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        stubRole("testrole005", SCOPE);

        keyManager.registerScope(localScope("new_scope", "Internal/testrole005"));

        // A new scope needs only the filtered role lookup, which must find a role beyond the first page.
        ArgumentCaptor<JsonObject> payload = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(1)).searchRoles(payload.capture());
        assertEquals("displayName eq testrole005", payload.getValue().get("filter").getAsString());
        ArgumentCaptor<WSO2IS7PatchRoleOperationInfo> patch =
                ArgumentCaptor.forClass(WSO2IS7PatchRoleOperationInfo.class);
        verify(rolesClient).patchRole(eq("id-testrole005"), patch.capture());
        List<WSO2IS7PatchRoleOperationInfo.Permission> permissions =
                patch.getValue().getOperations().get(0).getValue().getPermissions();
        assertEquals(2, permissions.size());
        assertEquals("new_scope", permissions.get(1).getValue());
        verify(rolesClient, never()).createRole(any());
    }

    @Test
    public void testRegisterScopeCreatesRoleWhenRoleSearchHasNoResources() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        JsonObject emptyResponse = new JsonObject();
        emptyResponse.addProperty("totalResults", 0);
        when(rolesClient.searchRoles(any(JsonObject.class))).thenReturn(emptyResponse);

        keyManager.registerScope(localScope("new_scope", "Internal/absentrole"));

        ArgumentCaptor<WSO2IS7RoleInfo> role = ArgumentCaptor.forClass(WSO2IS7RoleInfo.class);
        verify(rolesClient).createRole(role.capture());
        assertEquals("absentrole", role.getValue().getDisplayName());
        assertEquals("new_scope", role.getValue().getPermissions().get(0).get("value"));
        verify(rolesClient, never()).getRole(any());
        verify(rolesClient, never()).patchRole(any(), any());
    }

    @Test
    public void testRegisterScopeSkipsAbsentRoleWhenRoleCreationIsDisabled() throws Exception {
        useScopeResource();

        keyManager.registerScope(localScope("new_scope", "absentrole"));

        verify(rolesClient, times(1)).searchRoles(any(JsonObject.class));
        verify(rolesClient, never()).createRole(any());
        verify(rolesClient, never()).patchRole(any(), any());
    }

    @Test
    public void testGetAllScopesWithRolesOmittedReturnsEveryScopeWithoutRoles() throws Exception {
        useScopeResource(OTHER_SCOPE);
        setField("omitRolesInScopeList", true);

        Map<String, Scope> scopes = keyManager.getAllScopes();

        assertEquals(2, scopes.size());
        assertEquals(OTHER_SCOPE + "-display", scopes.get(OTHER_SCOPE).getName());
        // A WSO2 IS7 scope without a description is returned with an empty one.
        assertEquals("", scopes.get(OTHER_SCOPE).getDescription());
        assertNull(scopes.get(SCOPE).getRoles());
        assertNull(scopes.get(OTHER_SCOPE).getRoles());
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testGetAllScopesIncludesWSO2IS7RolesByDefault() throws Exception {
        useScopeResource(OTHER_SCOPE);

        Map<String, Scope> scopes = keyManager.getAllScopes();

        assertEquals(2, scopes.size());
        // WSO2 IS7 role names, including the role beyond the first page, as before roles could be omitted.
        assertEquals("testrole110,testrole005", scopes.get(SCOPE).getRoles());
        assertEquals("", scopes.get(OTHER_SCOPE).getRoles());
        // One full role read (2 pages) for all scopes.
        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(2)).searchRoles(payloads.capture());
        for (JsonObject payload : payloads.getAllValues()) {
            assertTrue(!payload.has("filter"));
        }
    }

    @Test
    public void testGetAllScopesWithNoScopesDoesNotSearchRoles() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = useScopeResource();
        when(apiResourceClient.getAPIResourceScopes("resource-id")).thenReturn(new JsonArray());

        assertTrue(keyManager.getAllScopes().isEmpty());
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test(expected = APIManagementException.class)
    public void testGetAllScopesWhenRoleSearchFailsThrows() throws Exception {
        useScopeResource();
        when(rolesClient.searchRoles(any(JsonObject.class)))
                .thenThrow(new KeyManagerClientException("Role search failed"));

        keyManager.getAllScopes();
    }

    @Test
    public void testOmitRolesInScopeListIsAnUncheckedConnectionConfiguration() {
        ConfigurationDto omitRoles = null;
        for (ConfigurationDto configuration : new WSO2IS7ConnectorConfiguration().getConnectionConfigurations()) {
            if ("omit_roles_in_scope_list".equals(configuration.getName())) {
                omitRoles = configuration;
            }
        }

        assertTrue(omitRoles != null);
        assertEquals("checkbox", omitRoles.getType());
        assertEquals(Boolean.FALSE, omitRoles.getDefaultValue());
        assertTrue(!omitRoles.isRequired());
    }

    @Test
    public void testGetAllScopesWithoutAPIResourceReturnsEmptyMap() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = useNoAPIResource();

        Map<String, Scope> scopes = keyManager.getAllScopes();

        assertTrue(scopes.isEmpty());
        verify(apiResourceClient, never()).getAPIResourceScopes(any());
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test(expected = APIManagementException.class)
    public void testGetAllScopesWhenScopeListingFailsThrows() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = useScopeResource();
        when(apiResourceClient.getAPIResourceScopes("resource-id"))
                .thenThrow(new KeyManagerClientException("Scope listing failed"));

        keyManager.getAllScopes();
    }

    @Test
    public void testGetScopeByNameWithoutAPIResourceDoesNotSearchRoles() throws Exception {
        useNoAPIResource();

        assertNull(keyManager.getScopeByName(SCOPE));
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test(expected = APIManagementException.class)
    public void testGetScopeByNameWhenRoleSearchFailsThrows() throws Exception {
        useScopeResource();
        when(rolesClient.searchRoles(any(JsonObject.class)))
                .thenThrow(new KeyManagerClientException("Role search failed"));

        keyManager.getScopeByName(SCOPE);
    }

    @Test
    public void testGetScopeByNameMapsWSO2IS7RoleNamesToAPIMRoles() throws Exception {
        useScopeResource();
        when(rolesClient.searchRoles(any(JsonObject.class))).thenReturn(rolesResponse(
                role("system_primary_creator", SCOPE),
                role("system_secondary_publisher", SCOPE),
                role("subscriber", SCOPE),
                role("viewer", OTHER_SCOPE)));

        Scope scope = keyManager.getScopeByName(SCOPE);

        assertEquals("creator,SECONDARY/publisher,Internal/subscriber", scope.getRoles());
    }

    @Test
    public void testGetScopeByNameIgnoresRolesReturnedWithoutPermissions() throws Exception {
        useScopeResource();
        // With the attribute restriction, WSO2 IS7 can leave out the permissions of a role that has none.
        JsonObject roleWithoutPermissions = new JsonObject();
        roleWithoutPermissions.addProperty("id", "id-emptyrole");
        roleWithoutPermissions.addProperty("displayName", "emptyrole");
        when(rolesClient.searchRoles(any(JsonObject.class)))
                .thenReturn(rolesResponse(roleWithoutPermissions, role("creator", SCOPE)));

        Scope scope = keyManager.getScopeByName(SCOPE);

        assertEquals("Internal/creator", scope.getRoles());
    }

    @Test
    public void testValidateScopesWithNullMakesNoCalls() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = useScopeResource();

        keyManager.validateScopes(null);

        verify(apiResourceClient, never()).getAPIResources(any());
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testValidateScopesWithMissingScopeDoesNotSearchRoles() throws Exception {
        useScopeResource();

        try {
            keyManager.validateScopes(Collections.singleton(localScope("missing_scope", null)));
            fail("Expected an APIManagementException for a scope missing in WSO2 IS7");
        } catch (APIManagementException e) {
            assertTrue(e.getMessage().contains("missing_scope"));
        }
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test
    public void testValidateScopesWithFoundAndMissingScopesNamesMissingScope() throws Exception {
        useScopeResource();
        Scope found = localScope(SCOPE, null);
        Scope missing = localScope("missing_scope", null);

        try {
            keyManager.validateScopes(new LinkedHashSet<>(Arrays.asList(found, missing)));
            fail("Expected an APIManagementException for a scope missing in WSO2 IS7");
        } catch (APIManagementException e) {
            assertTrue(e.getMessage().contains("missing_scope"));
        }
    }

    @Test
    public void testValidateScopesWithoutAPIResourceThrows() throws Exception {
        useNoAPIResource();

        try {
            keyManager.validateScopes(Collections.singleton(localScope(SCOPE, null)));
            fail("Expected an APIManagementException when the WSO2 IS7 API resource does not exist");
        } catch (APIManagementException e) {
            assertTrue(e.getMessage().contains(SCOPE));
        }
        verify(rolesClient, never()).searchRoles(any(JsonObject.class));
    }

    @Test(expected = APIManagementException.class)
    public void testValidateScopesWhenScopeListingFailsThrows() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = useScopeResource();
        when(apiResourceClient.getAPIResourceScopes("resource-id"))
                .thenThrow(new KeyManagerClientException("Scope listing failed"));

        keyManager.validateScopes(Collections.singleton(localScope(SCOPE, null)));
    }

    @Test(expected = APIManagementException.class)
    public void testValidateScopesWhenRoleSearchFailsThrows() throws Exception {
        useScopeResource();
        when(rolesClient.searchRoles(any(JsonObject.class)))
                .thenThrow(new KeyManagerClientException("Role search failed"));

        keyManager.validateScopes(Collections.singleton(localScope(SCOPE, null)));
    }

    @Test
    public void testUpdateResourceScopesWithOnlyNewScopesDoesNotReadAllRoles() throws Exception {
        useScopeResource();
        setField("enableRoleCreation", true);
        stubRole("testrole005");

        keyManager.updateResourceScopes(null, Collections.emptySet(),
                Collections.singleton(localScope("new_scope", "Internal/testrole005")),
                Collections.emptySet(), Collections.emptySet());

        // Only the filtered lookup of the bound role, no full role read.
        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, times(1)).searchRoles(payloads.capture());
        assertEquals("displayName eq testrole005", payloads.getValue().get("filter").getAsString());
        verify(rolesClient).patchRole(eq("id-testrole005"), any());
    }

    @Test
    public void testUpdateResourceScopesReadsAllRolesOnceForSeveralExistingScopes() throws Exception {
        useScopeResource(OTHER_SCOPE);
        setField("enableRoleCreation", true);
        stubRole("testrole005", SCOPE);
        stubRole("testrole110", SCOPE);

        keyManager.updateResourceScopes(null, new LinkedHashSet<>(Arrays.asList(SCOPE, OTHER_SCOPE)),
                new LinkedHashSet<>(Arrays.asList(localScope(SCOPE, "Internal/testrole110"),
                        localScope(OTHER_SCOPE, "Internal/testrole110"))),
                Collections.emptySet(), Collections.emptySet());

        ArgumentCaptor<JsonObject> payloads = ArgumentCaptor.forClass(JsonObject.class);
        verify(rolesClient, atLeastOnce()).searchRoles(payloads.capture());
        int unfilteredPages = 0;
        for (JsonObject payload : payloads.getAllValues()) {
            if (!payload.has("filter")) {
                unfilteredPages++;
            }
        }
        // One full role read (2 pages) for both existing scopes.
        assertEquals(2, unfilteredPages);
        verify(rolesClient).patchRole(eq("id-testrole005"), any());
    }

    /**
     * Mocks an API resource holding the test scope, the given extra scopes (held by no role) and paged role search
     * results.
     */
    private WSO2IS7APIResourceManagementClient useScopeResource(String... extraScopes) throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = mock(WSO2IS7APIResourceManagementClient.class);
        JsonObject apiResource = new JsonObject();
        apiResource.addProperty("id", "resource-id");
        JsonArray apiResources = new JsonArray();
        apiResources.add(apiResource);
        JsonObject apiResourcesResponse = new JsonObject();
        apiResourcesResponse.add("apiResources", apiResources);
        when(apiResourceClient.getAPIResources(any())).thenReturn(apiResourcesResponse);
        JsonObject scope = new JsonObject();
        scope.addProperty("id", "scope-id");
        scope.addProperty("name", SCOPE);
        scope.addProperty("displayName", SCOPE);
        scope.addProperty("description", "test");
        JsonArray scopes = new JsonArray();
        scopes.add(scope);
        for (String extraScope : extraScopes) {
            JsonObject extra = new JsonObject();
            extra.addProperty("id", extraScope + "-id");
            extra.addProperty("name", extraScope);
            extra.addProperty("displayName", extraScope + "-display");
            scopes.add(extra);
        }
        when(apiResourceClient.getAPIResourceScopes("resource-id")).thenReturn(scopes);
        setField("wso2IS7APIResourceManagementClient", apiResourceClient);
        when(rolesClient.searchRoles(any(JsonObject.class))).thenAnswer(
                invocation -> pagedResponse(invocation.getArgument(0), TOTAL_ROLES, true));
        return apiResourceClient;
    }

    /**
     * Returns a SCIM role search page of testrole001..testrole{total}, newest first, where testrole005 and
     * testrole110 hold the test scope.
     */
    private static JsonObject pagedResponse(JsonObject payload, int total, boolean includeTotalResults) {
        List<JsonObject> all = new ArrayList<>();
        for (int i = total; i >= 1; i--) {
            String name = String.format("testrole%03d", i);
            JsonObject role = new JsonObject();
            role.addProperty("id", "id-" + name);
            role.addProperty("displayName", name);
            JsonArray permissions = new JsonArray();
            if (i == 5 || i == 110) {
                JsonObject permission = new JsonObject();
                permission.addProperty("value", SCOPE);
                permissions.add(permission);
            }
            role.add("permissions", permissions);
            all.add(role);
        }
        if (payload.has("filter")) {
            String name = payload.get("filter").getAsString().replace("displayName eq ", "");
            List<JsonObject> matched = new ArrayList<>();
            for (JsonObject role : all) {
                if (name.equals(role.get("displayName").getAsString())) {
                    matched.add(role);
                }
            }
            all = matched;
        }
        int start = payload.has("startIndex") ? payload.get("startIndex").getAsInt() : 1;
        int count = payload.has("count") ? payload.get("count").getAsInt() : 100;
        JsonArray resources = new JsonArray();
        for (int i = start - 1; i < Math.min(all.size(), start - 1 + Math.min(count, 100)); i++) {
            resources.add(all.get(i));
        }
        JsonObject response = new JsonObject();
        if (includeTotalResults) {
            response.addProperty("totalResults", all.size());
        }
        response.add("Resources", resources);
        return response;
    }

    /**
     * Returns an APIM scope with the given key and comma separated role bindings.
     */
    private static Scope localScope(String key, String roles) {
        Scope scope = new Scope();
        scope.setKey(key);
        scope.setName(key);
        scope.setDescription("test");
        scope.setRoles(roles);
        return scope;
    }

    /**
     * Stubs the SCIM role lookup by ID for the given IS7 role, holding the given scopes as permissions.
     */
    private void stubRole(String name, String... scopes) throws Exception {
        WSO2IS7RoleInfo role = new WSO2IS7RoleInfo();
        role.setId("id-" + name);
        role.setDisplayName(name);
        List<Map<String, String>> permissions = new ArrayList<>();
        for (String scope : scopes) {
            permissions.add(Collections.singletonMap("value", scope));
        }
        role.setPermissions(permissions);
        when(rolesClient.getRole("id-" + name)).thenReturn(role);
    }

    /**
     * Mocks a WSO2 IS7 without the API resource that holds the APIM scopes.
     */
    private WSO2IS7APIResourceManagementClient useNoAPIResource() throws Exception {
        WSO2IS7APIResourceManagementClient apiResourceClient = mock(WSO2IS7APIResourceManagementClient.class);
        JsonObject apiResources = new JsonObject();
        apiResources.add("apiResources", new JsonArray());
        when(apiResourceClient.getAPIResources(any())).thenReturn(apiResources);
        setField("wso2IS7APIResourceManagementClient", apiResourceClient);
        return apiResourceClient;
    }

    /**
     * Returns a single-page SCIM role search response holding the given roles.
     */
    private static JsonObject rolesResponse(JsonObject... roles) {
        JsonArray resources = new JsonArray();
        for (JsonObject role : roles) {
            resources.add(role);
        }
        JsonObject response = new JsonObject();
        response.addProperty("totalResults", roles.length);
        response.add("Resources", resources);
        return response;
    }

    /**
     * Returns a SCIM role search result entry with the given display name, holding the given scopes.
     */
    private static JsonObject role(String displayName, String... scopes) {
        JsonObject role = new JsonObject();
        role.addProperty("id", "id-" + displayName);
        role.addProperty("displayName", displayName);
        JsonArray permissions = new JsonArray();
        for (String scope : scopes) {
            JsonObject permission = new JsonObject();
            permission.addProperty("value", scope);
            permissions.add(permission);
        }
        role.add("permissions", permissions);
        return role;
    }

    private JsonArray searchRoles(String filter) throws Exception {
        Method method = WSO2IS7KeyManager.class.getDeclaredMethod("searchRoles", String.class);
        method.setAccessible(true);
        return (JsonArray) method.invoke(keyManager, filter);
    }

    private void setField(String name, Object value) throws Exception {
        Field field = WSO2IS7KeyManager.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(keyManager, value);
    }
}
