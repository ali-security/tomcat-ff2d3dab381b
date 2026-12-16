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
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import javax.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for the handling of the temporary file used by a partial PUT
 * (CVE-2025-24813).
 * <p>
 * The temporary file used to be named after the path of the target resource
 * and was only deleted when the JVM exited. An attacker could therefore place
 * content of their choosing (for example a serialized session) at a
 * predictable location in the web application's temporary (work) directory.
 */
public class TestDefaultServletPartialPut extends TomcatBaseTest {

    private static final String PAYLOAD = "malicious session content";
    private static final String PAYLOAD_LEN = Integer.toString(PAYLOAD.length());
    private static final String PAYLOAD_LAST = Integer.toString(PAYLOAD.length() - 1);

    private File tempDocBase;
    private File contextTempDir;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "put").toFile();
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    /*
     * The partial PUT targets a path that maps to the name of a file used by
     * file based session persistence. No file derived from that path may be
     * created in the web application's temporary directory and the temporary
     * file that is used must not be retained once the request completes.
     */
    @Test
    public void testPartialPutTempFileNotRetained() throws Exception {
        startWebapp();

        Set<String> before = listTempDir();

        PutClient putClient = doPartialPut("/attack.session");
        Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse201());

        Set<String> after = listTempDir();
        for (String name : after) {
            Assert.assertFalse(name, name.contains("attack"));
        }
        Assert.assertEquals(before, after);

        // The partial PUT itself must still work
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/attack.session", responseBody, null);
        Assert.assertEquals(200, rc);
        Assert.assertEquals(PAYLOAD, responseBody.toString());
    }


    /*
     * The temporary file must also be removed when the partial PUT fails.
     */
    @Test
    public void testPartialPutTempFileNotRetainedOnFailure() throws Exception {
        startWebapp();

        Set<String> before = listTempDir();

        // A resource that ends in '/' cannot be written
        PutClient putClient = doPartialPut("/attack/");
        Assert.assertTrue(putClient.getResponseLine(),
                putClient.getResponseLine().startsWith("HTTP/1.1 409 "));

        Set<String> after = listTempDir();
        for (String name : after) {
            Assert.assertFalse(name, name.contains("attack"));
        }
        Assert.assertEquals(before, after);
    }


    private void startWebapp() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Disable caching
        ctxt.getResources().setCachingAllowed(false);

        contextTempDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull(contextTempDir);
        Assert.assertTrue(contextTempDir.isDirectory());
    }


    private Set<String> listTempDir() {
        String[] names = contextTempDir.list();
        Assert.assertNotNull(names);
        return new HashSet<>(Arrays.asList(names));
    }


    private PutClient doPartialPut(String path) throws Exception {
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT " + path + " HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes 0-" + PAYLOAD_LAST + "/" + PAYLOAD_LEN + CRLF +
                "Content-Length: " + PAYLOAD_LEN + CRLF +
                "Connection: close" + CRLF +
                CRLF +
                PAYLOAD
        });
        putClient.connect();
        putClient.processRequest(false);
        putClient.disconnect();
        return putClient;
    }


    private static class PutClient extends SimpleHttpClient {

        public PutClient(int port) {
            setPort(port);
        }


        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }
}
