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

import java.math.BigInteger;
import java.security.Principal;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

/**
 * Minimal X.509 certificate carrying only a public key, which is all that the JWT signature verification uses.
 * It is excluded from the PowerMock class loader, so that it can extend the JDK certificate class.
 */
public class PublicKeyCertificate extends X509Certificate {

    private final PublicKey publicKey;

    public PublicKeyCertificate(PublicKey publicKey) {

        this.publicKey = publicKey;
    }

    @Override
    public PublicKey getPublicKey() {

        return publicKey;
    }

    @Override
    public void checkValidity() {

    }

    @Override
    public void checkValidity(Date date) {

    }

    @Override
    public int getVersion() {

        return 3;
    }

    @Override
    public BigInteger getSerialNumber() {

        return BigInteger.ONE;
    }

    @Override
    public Principal getIssuerDN() {

        return null;
    }

    @Override
    public Principal getSubjectDN() {

        return null;
    }

    @Override
    public Date getNotBefore() {

        return null;
    }

    @Override
    public Date getNotAfter() {

        return null;
    }

    @Override
    public byte[] getTBSCertificate() {

        return new byte[0];
    }

    @Override
    public byte[] getSignature() {

        return new byte[0];
    }

    @Override
    public String getSigAlgName() {

        return null;
    }

    @Override
    public String getSigAlgOID() {

        return null;
    }

    @Override
    public byte[] getSigAlgParams() {

        return new byte[0];
    }

    @Override
    public boolean[] getIssuerUniqueID() {

        return new boolean[0];
    }

    @Override
    public boolean[] getSubjectUniqueID() {

        return new boolean[0];
    }

    @Override
    public boolean[] getKeyUsage() {

        return new boolean[0];
    }

    @Override
    public int getBasicConstraints() {

        return -1;
    }

    @Override
    public byte[] getEncoded() {

        return publicKey.getEncoded();
    }

    @Override
    public void verify(PublicKey key) {

    }

    @Override
    public void verify(PublicKey key, String sigProvider) {

    }

    @Override
    public String toString() {

        return "PublicKeyCertificate";
    }

    @Override
    public boolean hasUnsupportedCriticalExtension() {

        return false;
    }

    @Override
    public Set<String> getCriticalExtensionOIDs() {

        return Collections.emptySet();
    }

    @Override
    public Set<String> getNonCriticalExtensionOIDs() {

        return Collections.emptySet();
    }

    @Override
    public byte[] getExtensionValue(String oid) {

        return new byte[0];
    }
}
