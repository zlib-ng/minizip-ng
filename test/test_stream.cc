/* test_stream.cc - Test basic streaming functionality
   part of the minizip-ng project

   Copyright (C) Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

#include "mz.h"
#include "mz_strm.h"
#include "mz_strm_buf.h"
#include "mz_strm_mem.h"

#include <cstdlib>
#include <cstring>

#include <gtest/gtest.h>

typedef void (*stream_test_cb)(const char *name, int32_t count, const uint8_t *find, int32_t find_size,
                               mz_stream_find_cb find_cb);

static void test_stream_find_begin(const char *name, int32_t count, const uint8_t *find, int32_t find_size,
                                   mz_stream_find_cb find_cb) {
    void *mem_stream = NULL;
    int32_t i = 0;
    int32_t x = 0;
    int64_t last_pos = 0;
    int64_t position = 0;

    MZ_UNUSED(name);

    ASSERT_GT(find_size, 0);
    ASSERT_NE(find, nullptr);
    ASSERT_NE(find_cb, nullptr);

    for (i = 0; i < count; i++) {
        mem_stream = mz_stream_mem_create();
        ASSERT_NE(mem_stream, nullptr);
        mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE);

        /* Find when the needle is at the beginning of the stream */
        for (x = 0; x < i && x < find_size; x++)
            mz_stream_write_uint8(mem_stream, find[x]);
        while (x++ < i)
            mz_stream_write_uint8(mem_stream, 0);

        if (find_cb == mz_stream_find)
            mz_stream_seek(mem_stream, 0, MZ_SEEK_SET);

        find_cb(mem_stream, (const void *)find, find_size, i, &position);

        /* Should always find at the start of the stream if entire needle
           was written to stream */
        EXPECT_EQ(position, (i < find_size) ? -1 : 0) << "name: " << name << std::endl
                                                      << "find_size: " << find_size << std::endl
                                                      << "index: " << i << std::endl;

        mz_stream_seek(mem_stream, 0, MZ_SEEK_END);
        last_pos = mz_stream_tell(mem_stream);
        mz_stream_mem_delete(&mem_stream);

        /* Shouldn't be at the end of the stream */
        EXPECT_NE(position, last_pos);
    }
}

static void test_stream_find_end(const char *name, int32_t count, const uint8_t *find, int32_t find_size,
                                 mz_stream_find_cb find_cb) {
    void *mem_stream = NULL;
    int32_t i = 0;
    int32_t x = 0;
    int32_t y = 0;
    int64_t last_pos = 0;
    int64_t position = 0;

    MZ_UNUSED(name);

    ASSERT_GT(find_size, 0);
    ASSERT_NE(find, nullptr);
    ASSERT_NE(find_cb, nullptr);

    for (i = 0; i < count; i++) {
        mem_stream = mz_stream_mem_create();
        ASSERT_NE(mem_stream, nullptr);
        mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE);

        /* Find when the needle is at the end of the stream */
        for (x = 0; x < i - find_size; x++)
            mz_stream_write_uint8(mem_stream, 0);
        for (y = 0; x + y < i && y < find_size; y++)
            mz_stream_write_uint8(mem_stream, find[y]);

        if (find_cb == mz_stream_find)
            mz_stream_seek(mem_stream, 0, MZ_SEEK_SET);

        find_cb(mem_stream, (const void *)find, find_size, i, &position);

        /* Should always find after zeros if entire needle
           was written to stream */
        EXPECT_EQ(position, (i < find_size) ? -1 : (i - find_size)) << "name: " << name << std::endl
                                                                    << "find_size: " << find_size << std::endl
                                                                    << "index: " << i << std::endl;

        mz_stream_seek(mem_stream, 0, MZ_SEEK_END);
        last_pos = mz_stream_tell(mem_stream);
        mz_stream_mem_delete(&mem_stream);

        /* Shouldn't be at the end of the stream */
        EXPECT_NE(position, last_pos);
    }
}

static void test_stream_find_middle(const char *name, int32_t count, const uint8_t *find, int32_t find_size,
                                    mz_stream_find_cb find_cb) {
    void *mem_stream = NULL;
    int32_t i = 0;
    int32_t x = 0;
    int64_t last_pos = 0;
    int64_t position = 0;

    MZ_UNUSED(name);

    ASSERT_GT(find_size, 0);
    ASSERT_NE(find, nullptr);
    ASSERT_NE(find_cb, nullptr);

    for (i = 0; i < count; i++) {
        mem_stream = mz_stream_mem_create();
        ASSERT_NE(mem_stream, nullptr);
        mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE);

        /* Find when the neddle is in the middle of the stream */
        for (x = 0; x < i; x++)
            mz_stream_write_uint8(mem_stream, 0);
        mz_stream_write(mem_stream, find, find_size);
        for (x = 0; x < i; x++)
            mz_stream_write_uint8(mem_stream, 0);

        if (find_cb == mz_stream_find)
            mz_stream_seek(mem_stream, 0, MZ_SEEK_SET);

        find_cb(mem_stream, (const void *)find, find_size, i + find_size + i, &position);

        /* Should always find after initial set of zeros */
        EXPECT_EQ(position, i) << "name: " << name << std::endl
                               << "find_size: " << find_size << std::endl
                               << "index: " << i << std::endl;

        mz_stream_seek(mem_stream, 0, MZ_SEEK_END);
        last_pos = mz_stream_tell(mem_stream);
        mz_stream_mem_delete(&mem_stream);

        /* Shouldn't be at the end of the stream */
        EXPECT_NE(position, last_pos);
    }
}

static void test_stream_find_middle_odd(const char *name, int32_t count, const uint8_t *find, int32_t find_size,
                                        mz_stream_find_cb find_cb) {
    void *mem_stream = NULL;
    int32_t i = 0;
    int32_t x = 0;
    int64_t last_pos = 0;
    int64_t position = 0;

    MZ_UNUSED(name);

    ASSERT_GT(find_size, 0);
    ASSERT_NE(find, nullptr);
    ASSERT_NE(find_cb, nullptr);

    for (i = 0; i < count; i++) {
        mem_stream = mz_stream_mem_create();
        ASSERT_NE(mem_stream, nullptr);
        mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE);

        /* Find when the needle is in the middle of the stream */
        for (x = 0; x < i; x++)
            mz_stream_write_uint8(mem_stream, 0);
        mz_stream_write(mem_stream, find, find_size);
        for (x = 0; x < i + 1; x++)
            mz_stream_write_uint8(mem_stream, 0);

        if (find_cb == mz_stream_find)
            mz_stream_seek(mem_stream, 0, MZ_SEEK_SET);

        find_cb(mem_stream, (const void *)find, find_size, i + find_size + i + 1, &position);

        /* Should always find after initial set of zeros */
        EXPECT_EQ(position, i) << "name: " << name << std::endl
                               << "find_size: " << find_size << std::endl
                               << "index: " << i << std::endl;

        mz_stream_seek(mem_stream, 0, MZ_SEEK_END);
        last_pos = mz_stream_tell(mem_stream);
        mz_stream_mem_delete(&mem_stream);

        /* Shouldn't be at the end of the stream */
        EXPECT_NE(position, last_pos);
    }
}

struct stream_find_param {
    const char *name;
    stream_test_cb test_cb;
    mz_stream_find_cb find_cb;

    friend std::ostream &operator<<(std::ostream &os, const stream_find_param &param) {
        return os << "name: " << param.name;
    }
};

constexpr stream_find_param find_tests[] = {
    {             "begin",      test_stream_find_begin,         mz_stream_find},
    {     "begin reverse",      test_stream_find_begin, mz_stream_find_reverse},
    {               "end",        test_stream_find_end,         mz_stream_find},
    {       "end reverse",        test_stream_find_end, mz_stream_find_reverse},
    {            "middle",     test_stream_find_middle,         mz_stream_find},
    {    "middle reverse",     test_stream_find_middle, mz_stream_find_reverse},
    {        "middle odd", test_stream_find_middle_odd,         mz_stream_find},
    {"middle odd reverse", test_stream_find_middle_odd, mz_stream_find_reverse}
};

class stream_find : public ::testing::TestWithParam<stream_find_param> {};

INSTANTIATE_TEST_SUITE_P(stream, stream_find, testing::ValuesIn(find_tests));

TEST_P(stream_find, find) {
    const auto &param = GetParam();
    const char *find = "0123456789";
    int32_t c = 1;

    for (c = 1; c < (int32_t)strlen(find); c += 1)
        param.test_cb(param.name, 2096, (const uint8_t *)find, c, param.find_cb);
}

class stream_mem : public ::testing::Test {
  protected:
    void *mem_stream = NULL;

    void SetUp() override {
        mem_stream = mz_stream_mem_create();
        ASSERT_NE(mem_stream, nullptr);
    }

    void TearDown() override {
        mz_stream_mem_delete(&mem_stream);
    }
};

TEST_F(stream_mem, reopen_smaller) {
    uint8_t input[64];
    uint8_t output[16] = {0};
    int64_t length = -1;

    memset(input, 0x5a, sizeof(input));
    mz_stream_mem_set_grow_size(mem_stream, sizeof(input));
    ASSERT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_stream_mem_write(mem_stream, input, sizeof(input)), sizeof(input));
    ASSERT_EQ(mz_stream_mem_close(mem_stream), MZ_OK);

    mz_stream_mem_set_grow_size(mem_stream, sizeof(output));
    ASSERT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
    mz_stream_mem_get_buffer_length(mem_stream, &length);
    EXPECT_EQ(length, 0);
    ASSERT_EQ(mz_stream_mem_write(mem_stream, input, sizeof(output)), sizeof(output));
    ASSERT_EQ(mz_stream_mem_seek(mem_stream, 0, MZ_SEEK_SET), MZ_OK);
    ASSERT_EQ(mz_stream_mem_read(mem_stream, output, sizeof(output)), sizeof(output));
    EXPECT_EQ(memcmp(input, output, sizeof(output)), 0);
}

TEST_F(stream_mem, grow_preserves_data) {
    uint8_t input[80];
    uint8_t output[80] = {0};

    for (size_t i = 0; i < sizeof(input); i++)
        input[i] = (uint8_t)i;

    mz_stream_mem_set_grow_size(mem_stream, 64);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_stream_mem_write(mem_stream, input, 64), 64);
    ASSERT_EQ(mz_stream_mem_write(mem_stream, input + 64, 16), 16);
    ASSERT_EQ(mz_stream_mem_seek(mem_stream, 0, MZ_SEEK_SET), MZ_OK);
    ASSERT_EQ(mz_stream_mem_read(mem_stream, output, sizeof(output)), sizeof(output));
    EXPECT_EQ(memcmp(input, output, sizeof(output)), 0);
}

TEST_F(stream_mem, reject_invalid_capacity) {
    mz_stream_mem_set_grow_size(mem_stream, -1);
    EXPECT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_PARAM_ERROR);

#if SIZE_MAX < INT64_MAX
    mz_stream_mem_set_grow_size(mem_stream, (int64_t)SIZE_MAX + 1);
    EXPECT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_PARAM_ERROR);
#endif

    mz_stream_mem_set_grow_size(mem_stream, 16);
    EXPECT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
}

TEST_F(stream_mem, reject_negative_write_size) {
    uint8_t input[4] = {0};

    ASSERT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
    EXPECT_EQ(mz_stream_write(mem_stream, input, -1), MZ_PARAM_ERROR);
    EXPECT_EQ(mz_stream_write(mem_stream, input, sizeof(input)), sizeof(input));
}

/* Base stream that hands back fewer bytes than asked for, like a pipe or a socket */
#define TEST_SHORT_READ_SIZE (1000)

static int32_t stream_short_open(void *stream, const char *path, int32_t mode) {
    MZ_UNUSED(stream);
    MZ_UNUSED(path);
    MZ_UNUSED(mode);
    return MZ_OK;
}

static int32_t stream_short_is_open(void *stream) {
    MZ_UNUSED(stream);
    return MZ_OK;
}

static int32_t stream_short_read(void *stream, void *buf, int32_t size) {
    if (size > TEST_SHORT_READ_SIZE)
        size = TEST_SHORT_READ_SIZE;
    return mz_stream_read(((mz_stream *)stream)->base, buf, size);
}

static int32_t stream_short_write(void *stream, const void *buf, int32_t size) {
    return mz_stream_write(((mz_stream *)stream)->base, buf, size);
}

static int64_t stream_short_tell(void *stream) {
    return mz_stream_tell(((mz_stream *)stream)->base);
}

static int32_t stream_short_seek(void *stream, int64_t offset, int32_t origin) {
    return mz_stream_seek(((mz_stream *)stream)->base, offset, origin);
}

static int32_t stream_short_close(void *stream) {
    MZ_UNUSED(stream);
    return MZ_OK;
}

static int32_t stream_short_error(void *stream) {
    return mz_stream_error(((mz_stream *)stream)->base);
}

static mz_stream_vtbl stream_short_vtbl = {stream_short_open,
                                           stream_short_is_open,
                                           stream_short_read,
                                           stream_short_write,
                                           stream_short_tell,
                                           stream_short_seek,
                                           stream_short_close,
                                           stream_short_error,
                                           NULL,
                                           NULL,
                                           NULL,
                                           NULL};

TEST(stream_buffered, read_past_short_read) {
    void *mem_stream = NULL;
    void *buffered_stream = NULL;
    mz_stream short_stream;
    const int32_t size = 40000;
    uint8_t *input = (uint8_t *)malloc(size);
    uint8_t *output = (uint8_t *)malloc(size);
    int32_t i = 0;

    ASSERT_NE(input, nullptr);
    ASSERT_NE(output, nullptr);

    for (i = 0; i < size; i++)
        input[i] = (uint8_t)i;

    mem_stream = mz_stream_mem_create();
    ASSERT_NE(mem_stream, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, NULL, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_stream_mem_write(mem_stream, input, size), size);
    ASSERT_EQ(mz_stream_mem_seek(mem_stream, 0, MZ_SEEK_SET), MZ_OK);

    memset(&short_stream, 0, sizeof(short_stream));
    short_stream.vtbl = &stream_short_vtbl;
    mz_stream_set_base(&short_stream, mem_stream);

    buffered_stream = mz_stream_buffered_create();
    ASSERT_NE(buffered_stream, nullptr);
    mz_stream_set_base(buffered_stream, &short_stream);
    ASSERT_EQ(mz_stream_buffered_open(buffered_stream, NULL, MZ_OPEN_MODE_READ), MZ_OK);

    EXPECT_EQ(mz_stream_buffered_read(buffered_stream, output, size), size);
    EXPECT_EQ(memcmp(input, output, (size_t)size), 0);

    mz_stream_buffered_close(buffered_stream);
    mz_stream_buffered_delete(&buffered_stream);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);

    free(output);
    free(input);
}
