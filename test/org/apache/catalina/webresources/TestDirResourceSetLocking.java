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
package org.apache.catalina.webresources;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceLockSet;
import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.startup.ExpandWar;

/**
 * Tests for the locking that prevents concurrent reads and writes of the same
 * path in a {@link DirResourceSet} (CVE-2024-50379).
 * <p>
 * On a case insensitive file system, an HTTP GET for a path concurrent with an
 * HTTP PUT for the same path (with a different case) could result in a
 * partially constructed resource that bypassed the case sensitivity checks.
 * Reads and writes of the same path, ignoring case and after normalization,
 * must therefore be serialized.
 */
public class TestDirResourceSetLocking {

    private static final long BLOCKED_WAIT_MILLIS = 500;
    private static final long COMPLETE_WAIT_SECONDS = 10;

    private static final byte[] CONTENT = "<% out.print(\"pwned\"); %>".getBytes(StandardCharsets.ISO_8859_1);

    private Path tempDir;
    private DirResourceSet resourceSet;


    @Before
    public void setUp() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        resourceSet = new DirResourceSet(root, "/", tempDir.toFile().getAbsolutePath(), "/");
        resourceSet.setReadOnly(false);
        root.setMainResources(resourceSet);
    }


    @After
    public void tearDown() {
        ExpandWar.delete(tempDir.toFile());
    }


    @Test
    public void testDirResourceSetIsLockSet() {
        Assert.assertTrue(resourceSet instanceof WebResourceLockSet);
    }


    /*
     * An upload (PUT) must not proceed while a read (GET) of the same path,
     * using a different case, is in progress.
     */
    @Test
    public void testWriteBlockedByReadOfCaseVariant() throws Exception {
        ResourceLock readLock = resourceSet.lockForRead("/test.jsp");
        WriteTask writer = new WriteTask(resourceSet, "/TEST.JSP");
        try {
            start(writer);
            Assert.assertFalse("Write was not blocked by the read lock",
                    writer.done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
            Assert.assertFalse(new File(tempDir.toFile(), "TEST.JSP").exists());
        } finally {
            resourceSet.unlockForRead(readLock);
        }
        Assert.assertTrue(writer.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        Assert.assertTrue(writer.result);
        Assert.assertTrue(new File(tempDir.toFile(), "TEST.JSP").isFile());

        assertNoLocksRetained("/test.jsp");
    }


    /*
     * A read (GET) must not construct a resource while an upload (PUT) of the
     * same path, using a different case, is in progress.
     */
    @Test
    public void testReadBlockedByWriteOfCaseVariant() throws Exception {
        ResourceLock writeLock = resourceSet.lockForWrite("/Test.Jsp");
        ReadTask reader = new ReadTask(resourceSet, "/test.jsp");
        try {
            start(reader);
            Assert.assertFalse("Read was not blocked by the write lock",
                    reader.done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        } finally {
            resourceSet.unlockForWrite(writeLock);
        }
        Assert.assertTrue(reader.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        Assert.assertNotNull(reader.result);

        assertNoLocksRetained("/test.jsp");
    }


    /*
     * A delete (DELETE) must not proceed while a read (GET) of the same path,
     * using a different case, is in progress.
     */
    @Test
    public void testDeleteBlockedByReadOfCaseVariant() throws Exception {
        Assert.assertTrue(resourceSet.write("/delete.jsp", new ByteArrayInputStream(CONTENT), false));
        WebResource resource = resourceSet.getResource("/delete.jsp");
        Assert.assertTrue(resource.exists());

        ResourceLock readLock = resourceSet.lockForRead("/DELETE.jsp");
        DeleteTask deleter = new DeleteTask(resource);
        try {
            start(deleter);
            Assert.assertFalse("Delete was not blocked by the read lock",
                    deleter.done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
            Assert.assertTrue(new File(tempDir.toFile(), "delete.jsp").exists());
        } finally {
            resourceSet.unlockForRead(readLock);
        }
        Assert.assertTrue(deleter.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        Assert.assertTrue(deleter.result);
        Assert.assertFalse(new File(tempDir.toFile(), "delete.jsp").exists());

        assertNoLocksRetained("/delete.jsp");
    }


    /*
     * Equivalent paths must use the same lock.
     */
    @Test
    public void testWriteBlockedByReadOfEquivalentPath() throws Exception {
        ResourceLock readLock = resourceSet.lockForRead("/foo/../Test.jsp");
        WriteTask writer = new WriteTask(resourceSet, "/test.JSP");
        try {
            start(writer);
            Assert.assertFalse("Write was not blocked by the read lock",
                    writer.done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        } finally {
            resourceSet.unlockForRead(readLock);
        }
        Assert.assertTrue(writer.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        Assert.assertTrue(writer.result);

        assertNoLocksRetained("/test.jsp");
    }


    /*
     * Concurrent reads of the same path must not block each other.
     */
    @Test
    public void testReadNotBlockedByRead() throws Exception {
        ResourceLock readLock = resourceSet.lockForRead("/test.jsp");
        ReadTask reader = new ReadTask(resourceSet, "/TEST.jsp");
        try {
            start(reader);
            Assert.assertTrue("Read was blocked by another read lock",
                    reader.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
            Assert.assertNotNull(reader.result);
        } finally {
            resourceSet.unlockForRead(readLock);
        }

        assertNoLocksRetained("/test.jsp");
    }


    /*
     * Writes to different paths must not block each other.
     */
    @Test
    public void testWriteNotBlockedByReadOfDifferentPath() throws Exception {
        ResourceLock readLock = resourceSet.lockForRead("/other.jsp");
        WriteTask writer = new WriteTask(resourceSet, "/test.jsp");
        try {
            start(writer);
            Assert.assertTrue("Write was blocked by a read lock for a different path",
                    writer.done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
            Assert.assertTrue(writer.result);
        } finally {
            resourceSet.unlockForRead(readLock);
        }

        assertNoLocksRetained("/other.jsp");
        assertNoLocksRetained("/test.jsp");
    }


    private void assertNoLocksRetained(String path) {
        // If no other locks are held for the path, a new ResourceLock is
        // created with a usage count of one.
        ResourceLock lock = resourceSet.lockForWrite(path);
        try {
            Assert.assertEquals(1, lock.count.get());
        } finally {
            resourceSet.unlockForWrite(lock);
        }
    }


    private static void start(Runnable task) {
        Thread t = new Thread(task);
        t.setDaemon(true);
        t.start();
    }


    private static class WriteTask implements Runnable {

        private final DirResourceSet resourceSet;
        private final String path;
        private final CountDownLatch done = new CountDownLatch(1);
        private volatile boolean result = false;

        WriteTask(DirResourceSet resourceSet, String path) {
            this.resourceSet = resourceSet;
            this.path = path;
        }

        @Override
        public void run() {
            try {
                result = resourceSet.write(path, new ByteArrayInputStream(CONTENT), true);
            } finally {
                done.countDown();
            }
        }
    }


    private static class ReadTask implements Runnable {

        private final DirResourceSet resourceSet;
        private final String path;
        private final CountDownLatch done = new CountDownLatch(1);
        private volatile WebResource result = null;

        ReadTask(DirResourceSet resourceSet, String path) {
            this.resourceSet = resourceSet;
            this.path = path;
        }

        @Override
        public void run() {
            try {
                result = resourceSet.getResource(path);
            } finally {
                done.countDown();
            }
        }
    }


    private static class DeleteTask implements Runnable {

        private final WebResource resource;
        private final CountDownLatch done = new CountDownLatch(1);
        private volatile boolean result = false;

        DeleteTask(WebResource resource) {
            this.resource = resource;
        }

        @Override
        public void run() {
            try {
                result = resource.delete();
            } finally {
                done.countDown();
            }
        }
    }
}
