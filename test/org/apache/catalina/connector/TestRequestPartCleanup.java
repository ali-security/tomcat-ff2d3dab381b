/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.catalina.connector;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that the temporary copies of uploaded parts written to local storage
 * are removed as soon as the processing of a multipart upload fails rather
 * than being left for garbage collection to delete.
 */
public class TestRequestPartCleanup extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "TomcatMultipartBoundary";

    /**
     * A multipart request that fails part way through processing (here because
     * a form field takes the request over maxPostSize after a file has already
     * been written to disk) must not leave temporary files behind.
     */
    @Test
    public void testTemporaryFilesRemovedOnFailure() throws Exception {
        String body = doMultipartRequest(30);

        Assert.assertTrue(body, body.contains("getParts=IllegalStateException"));
        Assert.assertTrue(body, body.contains("files=0"));
    }

    /**
     * Control - confirms the parts of the request used above are written to
     * disk when processing succeeds so the failure test genuinely exercises
     * the clean-up of temporary files.
     */
    @Test
    public void testTemporaryFilesWrittenOnSuccess() throws Exception {
        String body = doMultipartRequest(10000);

        Assert.assertTrue(body, body.contains("getParts=2"));
        Assert.assertTrue(body, body.contains("files=2"));
    }

    private String doMultipartRequest(int maxPostSize) throws Exception {
        File location = new File(getTemporaryDirectory(), "upload-location");
        Assert.assertTrue(location.mkdirs() || location.isDirectory());
        addDeleteOnTearDown(location);

        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet(location));
        // A zero threshold means every non-empty part is written to disk
        w.setMultipartConfigElement(
                new MultipartConfigElement(location.getAbsolutePath(), -1, -1, 0));
        ctx.addServletMappingDecoded("/parts", "parts");

        tomcat.getConnector().setMaxPostSize(maxPostSize);
        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        reqHead.put("Content-Type",
                Collections.singletonList("multipart/form-data; boundary=" + BOUNDARY));

        ByteChunk out = new ByteChunk();
        int rc = postUrl(buildBody(), "http://localhost:" + getPort() + "/parts", out,
                reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        return out.toString();
    }

    private static byte[] buildBody() {
        StringBuilder sb = new StringBuilder();
        // A file part. This does not count towards maxPostSize.
        sb.append("--").append(BOUNDARY).append(CRLF);
        sb.append("Content-Disposition: form-data; name=\"f0\"; filename=\"f0.bin\"");
        sb.append(CRLF);
        sb.append("Content-Type: application/octet-stream").append(CRLF).append(CRLF);
        for (int j = 0; j < 64; j++) {
            sb.append('f');
        }
        sb.append(CRLF);
        // A form field. The equivalent size is 2 + 1 + 64 + 1 == 68.
        sb.append("--").append(BOUNDARY).append(CRLF);
        sb.append("Content-Disposition: form-data; name=\"p1\"");
        sb.append(CRLF).append(CRLF);
        for (int j = 0; j < 64; j++) {
            sb.append('x');
        }
        sb.append(CRLF);
        sb.append("--").append(BOUNDARY).append("--").append(CRLF);

        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final File location;

        PartsServlet(File location) {
            this.location = location;
        }

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");

            PrintWriter out = resp.getWriter();

            try {
                out.println("getParts=" + req.getParts().size());
            } catch (IllegalStateException ise) {
                out.println("getParts=IllegalStateException");
            }

            // Count the temporary copies of uploaded parts still on disk
            int count = 0;
            File[] files = location.listFiles();
            if (files != null) {
                for (File file : files) {
                    if (file.getName().startsWith("upload_")) {
                        count++;
                    }
                }
            }
            out.println("files=" + count);
        }
    }
}
