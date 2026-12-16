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
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the counting of active HTTP/2 streams (CVE-2024-34750).
 * <p>
 * The count of active streams is used to enforce maxConcurrentStreams and to
 * select the connection timeout. If a stream that is reset by the server (for
 * example because of excessive headers) is not removed from the count, or if a
 * stream is removed from the count without having been added to it, the count
 * is wrong. The connection then uses an infinite timeout and is never closed
 * once it is idle.
 * <p>
 * Each test performs the attack on a connection that permits a single
 * concurrent stream and then checks that:
 * <ul>
 * <li>a new stream is not refused (the count has not been left too high)</li>
 * <li>the idle connection is closed by the keep-alive timeout (the count is
 *     exactly zero)</li>
 * </ul>
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final int KEEP_ALIVE_TIMEOUT = 3000;

    private static final int MAX_HEADER_COUNT = 10;


    /*
     * Excessive headers in the request header block. The stream is reset by
     * the server before the headers are fully processed.
     */
    @Test
    public void testExcessiveRequestHeaders() throws Exception {
        connect(0);

        List<Header> headers = new ArrayList<>();
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "http"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", "localhost:" + getPort()));
        for (int i = 0; i < MAX_HEADER_COUNT * 2; i++) {
            headers.add(new Header("x-test-" + i, "value-" + i));
        }

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(2048);
        buildGetRequest(frameHeader, headersPayload, null, headers, 3);
        writeFrame(frameHeader, headersPayload);

        readUntil("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]");

        doTestStreamCountRestored(5);
    }


    /*
     * Excessive trailer headers. The stream has been fully opened (and is
     * being processed) when it is reset by the server.
     */
    @Test
    public void testExcessiveTrailerHeaders() throws Exception {
        connect(0);

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                null, trailerFrameHeader, trailerPayload, 3);

        writeFrame(headersFrameHeader, headersPayload);
        writeFrame(dataFrameHeader, dataPayload);
        writeFrame(trailerFrameHeader, trailerPayload);

        readUntil("3-RST-");

        doTestStreamCountRestored(5);
    }


    /*
     * The response is complete before the client has finished sending the
     * request so the server resets the stream while it is still active.
     */
    @Test
    public void testResetOfActiveStreamAfterResponse() throws Exception {
        connect(Constants.DEFAULT_MAX_TRAILER_COUNT);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildSimpleGetRequest(frameHeader, headersPayload, null, 3);
        // End of headers but not end of stream
        frameHeader[4] = 0x04;
        writeFrame(frameHeader, headersPayload);

        readUntil("3-RST-[" + Http2Error.CANCEL.getCode() + "]");
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-EndOfStream"));

        doTestStreamCountRestored(5);
    }


    /*
     * A stream created by a PRIORITY frame before the request headers for that
     * stream are received must be counted once it becomes active else
     * completing it will remove it from the count without it having been added.
     */
    @Test
    public void testPriorityBeforeHeaders() throws Exception {
        connect(Constants.DEFAULT_MAX_TRAILER_COUNT);

        sendPriority(3, 0, 16);
        sendSimpleGetRequest(3);

        readUntil("3-EndOfStream");
        Assert.assertFalse(output.getTrace(), output.getTrace().contains("3-RST-"));

        doTestStreamCountRestored(5);
    }


    private void connect(int maxTrailerCount) throws Exception {
        // Only allow a single concurrent stream so a stream that is left in the
        // active count causes the next stream to be refused.
        enableHttp2(1);
        http2Protocol.setKeepAliveTimeout(KEEP_ALIVE_TIMEOUT);
        http2Protocol.setMaxHeaderCount(MAX_HEADER_COUNT);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        http2Protocol.setMaxTrailerCount(maxTrailerCount);
        // Disable overhead protection for window update as it breaks some tests
        http2Protocol.setOverheadWindowUpdateThreshold(0);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();

        // validateHttp2InitialResponse() - modified for maxConcurrentStreams
        parser.readFrame();
        parser.readFrame();
        parser.readFrame();
        parser.readFrame();
        parser.readFrame();

        Assert.assertEquals("0-Settings-[3]-[1]\n" +
                "0-Settings-End\n" +
                "0-Settings-Ack\n" +
                "0-Ping-[0,0,0,0,0,0,0,1]\n" +
                getSimpleResponseTrace(1)
                , output.getTrace());
        output.clearTrace();
    }


    private void doTestStreamCountRestored(int streamId) throws Exception {
        // Any frames still in flight for the earlier stream are not relevant
        output.clearTrace();

        // A new stream must not be refused
        sendSimpleGetRequest(streamId);
        readUntil(streamId + "-EndOfStream", streamId + "-RST-");
        String trace = output.getTrace();
        Assert.assertFalse(trace, trace.contains(streamId + "-RST-"));
        Assert.assertTrue(trace, trace.contains(streamId + "-EndOfStream"));

        // No streams are active so the idle connection must be closed once the
        // keep-alive timeout expires
        output.clearTrace();
        long start = System.nanoTime();
        try {
            while (!output.getTrace().contains("0-Goaway-")) {
                parser.readFrame(true);
            }
        } catch (SocketTimeoutException ste) {
            Assert.fail("The idle connection was not closed: " + output.getTrace());
        } catch (IOException ioe) {
            // Expected if the server closes the connection before (or
            // without) the GOAWAY frame being read
        }
        long durationMillis = (System.nanoTime() - start) / 1000000;

        trace = output.getTrace();
        if (trace.contains("0-Goaway-")) {
            String goaway = trace.substring(trace.indexOf("0-Goaway-"));
            Assert.assertTrue(goaway, goaway.startsWith(
                    "0-Goaway-[" + streamId + "]-[" + Http2Error.NO_ERROR.getCode() + "]-["));
        }
        Assert.assertTrue("Connection closed after [" + durationMillis + "] ms",
                durationMillis < KEEP_ALIVE_TIMEOUT * 5);
    }


    private void readUntil(String... markers) throws Exception {
        int frameCount = 0;
        while (frameCount < 100) {
            String trace = output.getTrace();
            for (String marker : markers) {
                if (trace.contains(marker)) {
                    return;
                }
            }
            parser.readFrame(true);
            frameCount++;
        }
        Assert.fail("Expected frame(s) not received: " + output.getTrace());
    }
}
