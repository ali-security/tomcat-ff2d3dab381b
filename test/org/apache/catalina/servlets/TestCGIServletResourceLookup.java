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
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that the CGI servlet locates scripts via the web application's
 * resources so that the protections provided by the resources implementation
 * (case sensitivity checks, symbolic link checks etc.) are applied
 * (CVE-2025-46701).
 * <p>
 * The CGI servlet is configured with an executable that does not exist. If a
 * script is found, the servlet attempts to execute it, the execution fails and
 * the request results in a 500 response. If a script is not found, the request
 * results in a 404 response.
 */
public class TestCGIServletResourceLookup extends TomcatBaseTest {

    private static final String SCRIPT_NAME = "test.sh";
    private static final String LINK_NAME = "link.sh";

    private File appDir;
    private File outsideDir;


    @Test
    public void testScriptFound() throws Exception {
        setUpCgi(false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME, res, null);

        // Script is found and execution is attempted (and fails)
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
    }


    @Test
    public void testScriptCaseVariantNotFound() throws Exception {
        setUpCgi(false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" +
                SCRIPT_NAME.toUpperCase(Locale.ENGLISH), res, null);

        // On a case insensitive file system, the case variant must not be
        // found as that would bypass case sensitive security constraints
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    @Test
    public void testSymlinkedScriptOutsideWebAppNotFound() throws Exception {
        setUpCgi(true);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + LINK_NAME, res, null);

        // The resources implementation does not allow linking by default so
        // the script must not be found (and therefore not executed)
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    @Test
    public void testCgiPathPrefixScriptFound() throws Exception {
        setUpCgi(false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "/extra/path/info", res, null);

        // Script is found and execution is attempted (and fails)
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
    }


    private void setUpCgi(boolean createLink) throws Exception {
        File tempDir = getTemporaryDirectory();

        appDir = new File(tempDir, "cgi-resource-lookup-app");
        File cgiDir = new File(appDir, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs() || cgiDir.isDirectory());
        addDeleteOnTearDown(appDir);

        writeScript(new File(cgiDir, SCRIPT_NAME));

        if (createLink) {
            outsideDir = new File(tempDir, "cgi-resource-lookup-outside");
            Assert.assertTrue(outsideDir.mkdirs() || outsideDir.isDirectory());
            addDeleteOnTearDown(outsideDir);
            File target = new File(outsideDir, "target.sh");
            writeScript(target);

            File link = new File(cgiDir, LINK_NAME);
            try {
                Files.createSymbolicLink(link.toPath(), target.getAbsoluteFile().toPath());
            } catch (IOException | UnsupportedOperationException | SecurityException e) {
                // Symbolic links not supported on this platform / for this user
                Assume.assumeTrue("Unable to create symbolic link", false);
            }
            // The link must be visible to the file system for the test to be
            // meaningful
            Assume.assumeTrue(link.isFile());
        }

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        w.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        w.addInitParameter("executable", "tomcat-cgi-test-executable-that-does-not-exist");
        ctx.addServletMappingDecoded("/cgi/*", "cgi");

        tomcat.start();
    }


    private static void writeScript(File f) throws IOException {
        try (OutputStream os = new FileOutputStream(f)) {
            os.write("echo test\n".getBytes(StandardCharsets.ISO_8859_1));
        }
    }
}
