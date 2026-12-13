/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.StoreType;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.openssl.OpenSSLConf;
import org.apache.tomcat.util.net.openssl.OpenSSLConfCmd;

/*
 * Tests that the certificate revocation list configuration is applied by the
 * OpenSSL implementations regardless of how the server certificate is
 * provided and that a failure to load the configured revocation list prevents
 * the connector from starting.
 */
@RunWith(Parameterized.class)
public class TestOpenSSLCertificateRevocation extends TomcatBaseTest {

    private static final String OPENSSL_FFM_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    @Parameterized.Parameters(name = "{0}-{3}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        for (StoreType storeType : new StoreType[] { StoreType.KEYSTORE, StoreType.PEM } ) {
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", storeType});
            parameterSets.add(new Object[] {
                    "OpenSSL-FFM", Boolean.TRUE, OPENSSL_FFM_IMPLEMENTATION, storeType});
        }

        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public String sslImplementationName;

    @Parameter(3)
    public StoreType storeType;


    @Test
    public void testClientCertWithoutRevocationList() throws Exception {
        TesterSupport.configureClientSsl();

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        // No revocation list configured so the client certificate is accepted
        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    @Test
    public void testClientCertWithRevocationListPath() throws Exception {
        // An empty directory. Revocation checking is enabled but no CRL is
        // available for the issuer of the client certificate.
        File crlDir = new File(getTemporaryDirectory(), "crl-empty");
        Assert.assertTrue(crlDir.isDirectory() || crlDir.mkdirs());
        addDeleteOnTearDown(crlDir);
        getSSLHostConfig().setCertificateRevocationListPath(crlDir.getAbsolutePath());

        TesterSupport.configureClientSsl();

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        // The revocation status of the client certificate can't be determined
        // so the client certificate must be rejected. If the revocation list
        // configuration was ignored, the client certificate would be accepted.
        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected - the TLS handshake should fail
        }
        Assert.assertNull("Client certificate accepted without a revocation check", res);
    }


    @Test
    public void testRevocationListFileNotFound() throws Exception {
        File crlFile = new File(getTemporaryDirectory(), "crl-does-not-exist.pem");
        Assert.assertFalse(crlFile.exists());
        doTestRevocationListFileLoadFailure(crlFile);
    }


    @Test
    public void testRevocationListFileInvalid() throws Exception {
        // The file exists but OpenSSL can't load a CRL from it
        File crlFile = new File(getTemporaryDirectory(), "crl-invalid.pem");
        Files.write(crlFile.toPath(), "This is not a CRL".getBytes(StandardCharsets.US_ASCII));
        addDeleteOnTearDown(crlFile);
        doTestRevocationListFileLoadFailure(crlFile);
    }


    private void doTestRevocationListFileLoadFailure(File crlFile) throws Exception {
        getSSLHostConfig().setCertificateRevocationListFile(crlFile.getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        // Check the state of the connector rather than relying on the exception
        connector.setThrowOnFailure(false);
        tomcat.start();

        // The configured revocation list could not be loaded so the connector
        // must not start without revocation checks
        Assert.assertEquals(LifecycleState.FAILED, connector.getState());
    }


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        connector.setPort(0);
        connector.setScheme("https");
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        connector.addSslHostConfig(sslHostConfig);

        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);

        // Server certificate
        switch (storeType) {
        case KEYSTORE: {
            SSLHostConfigCertificate sslHostConfigCertificate = new SSLHostConfigCertificate(sslHostConfig, Type.RSA);
            sslHostConfigCertificate.setCertificateKeystoreFile(getPath(TesterSupport.LOCALHOST_RSA_JKS));
            sslHostConfig.addCertificate(sslHostConfigCertificate);
            break;
        }
        case PEM: {
            SSLHostConfigCertificate sslHostConfigCertificate = new SSLHostConfigCertificate(sslHostConfig, Type.RSA);
            sslHostConfigCertificate.setCertificateFile(getPath(TesterSupport.LOCALHOST_RSA_CERT_PEM));
            sslHostConfigCertificate.setCertificateKeyFile(getPath(TesterSupport.LOCALHOST_RSA_KEY_PEM));
            sslHostConfig.addCertificate(sslHostConfigCertificate);
            break;
        }
        }

        // Client certificate verification using the OpenSSL trusted CA file
        sslHostConfig.setCaCertificateFile(getPath(TesterSupport.CA_CERT_PEM));
        sslHostConfig.setCertificateVerification("required");

        if (OPENSSL_FFM_IMPLEMENTATION.equals(sslImplementationName)) {
            // The FFM implementation checks OCSP by default and fails if the
            // OCSP status can't be determined. The test client certificate
            // does not specify an OCSP responder so disable OCSP to test the
            // revocation list on its own.
            OpenSSLConf conf = new OpenSSLConf();
            OpenSSLConfCmd cmd = new OpenSSLConfCmd();
            cmd.setName("NO_OCSP_CHECK");
            cmd.setValue("true");
            conf.addCmd(cmd);
            sslHostConfig.setOpenSslConf(conf);
        }

        // Simple webapp
        Context ctxt = getProgrammaticRootContext();
        Tomcat.addServlet(ctxt, "TesterServlet", new TesterServlet());
        ctxt.addServletMappingDecoded("/*", "TesterServlet");
    }


    private SSLHostConfig getSSLHostConfig() {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        return connector.findSslHostConfigs()[0];
    }


    private static String getPath(String relativePath) {
        File f = new File(relativePath);
        return f.getAbsolutePath();
    }
}
