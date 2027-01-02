/* test_stream_compress.cc - Test basic compression
   part of the minizip-ng project

   Copyright (C) Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

#include "mz.h"
#include "mz_os.h"
#include "mz_strm.h"
#include "mz_strm_mem.h"
#include "mz_strm_os.h"

#ifdef HAVE_BZIP2
#  include "mz_strm_bzip.h"
#endif
#ifdef HAVE_LZMA
#  include "mz_strm_lzma.h"
#endif
#ifdef HAVE_PPMD
#  include "mz_strm_ppmd.h"
#endif
#ifdef HAVE_ZLIB
#  include "mz_strm_zlib.h"
#endif
#ifdef HAVE_ZSTD
#  include "mz_strm_zstd.h"
#endif

#include <gtest/gtest.h>

#include <vector>

#ifndef MZ_ZIP_NO_COMPRESSION

#ifndef MZ_ZIP_NO_DECOMPRESSION
static void test_compare_stream_to_end(void *source1, void *source2) {
    uint8_t source1_buf[4096];
    uint8_t source2_buf[4096];
    int32_t source1_read = 0;
    int32_t source2_read = 0;

    do {
        source1_read = mz_stream_read(source1, source1_buf, sizeof(source1_buf));
        source2_read = mz_stream_read(source2, source2_buf, sizeof(source2_buf));

        EXPECT_EQ(source1_read, source2_read);
        if (source1_read <= 0)
            break;

        EXPECT_EQ(memcmp(source1_buf, source2_buf, source1_read), 0);
    } while (1);
}
#endif

static void test_compress(const char *method, mz_stream_create_cb create_compress) {
    int64_t total_in = 0;
    int64_t total_out = 0;
    void *org_stream = NULL;
    void *compress_stream = NULL;
    void *deflate_stream = NULL;
#ifndef MZ_ZIP_NO_DECOMPRESSION
    void *uncompress_stream = NULL;
    void *inflate_stream = NULL;
#endif

    /* Open file to be compressed */
    org_stream = mz_stream_os_create();
    ASSERT_NE(org_stream, nullptr);
    ASSERT_EQ(mz_stream_os_open(org_stream, "LICENSE", MZ_OPEN_MODE_READ), MZ_OK);

    /* Compress data into memory stream */
    compress_stream = mz_stream_mem_create();
    ASSERT_NE(compress_stream, nullptr);
    ASSERT_EQ(mz_stream_mem_open(compress_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);

    deflate_stream = create_compress();
    ASSERT_NE(deflate_stream, nullptr);
    mz_stream_set_base(deflate_stream, compress_stream);

    /* Copy data from file stream and write to compression stream */
    mz_stream_open(deflate_stream, NULL, MZ_OPEN_MODE_WRITE);
    mz_stream_copy_stream_to_end(deflate_stream, NULL, org_stream, NULL);
    mz_stream_close(deflate_stream);

    mz_stream_get_prop_int64(deflate_stream, MZ_STREAM_PROP_TOTAL_IN, &total_in);
    EXPECT_EQ(total_in, mz_stream_tell(org_stream));

    mz_stream_get_prop_int64(deflate_stream, MZ_STREAM_PROP_TOTAL_OUT, &total_out);
    EXPECT_EQ(total_out, mz_stream_tell(compress_stream));

    mz_stream_delete(&deflate_stream);

    printf("%s compressed from %u to %u\n", method, (uint32_t)total_in, (uint32_t)total_out);

#ifndef MZ_ZIP_NO_DECOMPRESSION
    /* Decompress data into memory stream */
    uncompress_stream = mz_stream_mem_create();
    ASSERT_NE(uncompress_stream, nullptr);
    ASSERT_EQ(mz_stream_mem_open(uncompress_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);

    mz_stream_seek(compress_stream, 0, MZ_SEEK_SET);

    inflate_stream = create_compress();
    ASSERT_NE(inflate_stream, nullptr);
    mz_stream_set_base(inflate_stream, compress_stream);

    mz_stream_open(inflate_stream, NULL, MZ_OPEN_MODE_READ);
    mz_stream_copy_stream_to_end(uncompress_stream, NULL, inflate_stream, NULL);
    mz_stream_close(inflate_stream);

    mz_stream_get_prop_int64(inflate_stream, MZ_STREAM_PROP_TOTAL_IN, &total_in);
    EXPECT_EQ(total_in, mz_stream_tell(compress_stream));

    mz_stream_get_prop_int64(inflate_stream, MZ_STREAM_PROP_TOTAL_OUT, &total_out);
    EXPECT_EQ(total_out, mz_stream_tell(uncompress_stream));

    mz_stream_delete(&inflate_stream);

    printf("%s uncompressed from %u to %u\n", method, (uint32_t)total_in, (uint32_t)total_out);

    /* Compare uncompress stream to original file stream */
    mz_stream_seek(org_stream, 0, MZ_SEEK_SET);
    mz_stream_seek(uncompress_stream, 0, MZ_SEEK_SET);

    test_compare_stream_to_end(org_stream, uncompress_stream);

    mz_stream_mem_close(uncompress_stream);
    mz_stream_mem_delete(&uncompress_stream);
#endif

    mz_stream_mem_close(compress_stream);
    mz_stream_mem_delete(&compress_stream);

    mz_stream_os_close(org_stream);
    mz_stream_os_delete(&org_stream);
}

#ifdef HAVE_BZIP2
TEST(stream, bzip) {
    return test_compress("bzip", mz_stream_bzip_create);
}
#endif
#ifdef HAVE_LZMA
TEST(stream, lzma) {
    return test_compress("lzma", mz_stream_lzma_create);
}
#endif
#ifdef HAVE_PPMD
TEST(stream, ppmd) {
    return test_compress("ppmd", mz_stream_ppmd_create);
}

#ifndef MZ_ZIP_NO_DECOMPRESSION
TEST(stream, ppmd_large_write) {
    std::vector<uint8_t> org_buf(64 * 1024);
    std::vector<uint8_t> uncompress_buf(org_buf.size());
    void *compress_stream = NULL;
    void *ppmd_stream = NULL;
    int32_t size = (int32_t)org_buf.size();
    uint32_t value = 1013904226;

    /* Incompressible data fills the output buffer partway through a symbol */
    for (size_t i = 0; i < org_buf.size(); i++) {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        org_buf[i] = (uint8_t)(value >> 11);
    }

    compress_stream = mz_stream_mem_create();
    ASSERT_NE(compress_stream, nullptr);
    ASSERT_EQ(mz_stream_mem_open(compress_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);

    ppmd_stream = mz_stream_ppmd_create();
    ASSERT_NE(ppmd_stream, nullptr);
    mz_stream_set_base(ppmd_stream, compress_stream);
    ASSERT_EQ(mz_stream_open(ppmd_stream, NULL, MZ_OPEN_MODE_WRITE), MZ_OK);
    EXPECT_EQ(mz_stream_write(ppmd_stream, org_buf.data(), size), size);
    EXPECT_EQ(mz_stream_close(ppmd_stream), MZ_OK);
    mz_stream_delete(&ppmd_stream);

    ASSERT_EQ(mz_stream_seek(compress_stream, 0, MZ_SEEK_SET), MZ_OK);

    ppmd_stream = mz_stream_ppmd_create();
    ASSERT_NE(ppmd_stream, nullptr);
    mz_stream_set_base(ppmd_stream, compress_stream);
    ASSERT_EQ(mz_stream_open(ppmd_stream, NULL, MZ_OPEN_MODE_READ), MZ_OK);
    EXPECT_EQ(mz_stream_read(ppmd_stream, uncompress_buf.data(), size), size);
    EXPECT_TRUE(org_buf == uncompress_buf);
    mz_stream_close(ppmd_stream);
    mz_stream_delete(&ppmd_stream);

    mz_stream_mem_close(compress_stream);
    mz_stream_mem_delete(&compress_stream);
}
#endif
#endif
#ifdef HAVE_ZLIB
TEST(stream, zlib) {
    return test_compress("zlib", mz_stream_zlib_create);
}
#endif
#ifdef HAVE_ZSTD
TEST(stream, zstd) {
    return test_compress("zstd", mz_stream_zstd_create);
}
#endif

#endif
