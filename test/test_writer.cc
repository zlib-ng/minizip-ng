/* test_writer.cc - Test zip writer functionality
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
#include "mz_zip.h"
#include "mz_zip_rw.h"

#include <gtest/gtest.h>

#include <fstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#  include <direct.h>
#  define rmdir _rmdir
#else
#  include <unistd.h>
#endif

class zip_writer_test : public ::testing::Test {
  protected:
    void SetUp() override {
        ASSERT_EQ(mz_dir_make(root_path.c_str()), MZ_OK);

        std::ofstream entry(entry_path);
        ASSERT_TRUE(entry.is_open());
        entry << std::string(4096, 'a');
    }

    void TearDown() override {
        if (writer) {
            mz_zip_writer_close(writer);
            mz_zip_writer_delete(&writer);
        }

        mz_os_unlink(archive_path.c_str());
        mz_os_unlink(entry_path.c_str());
        rmdir(root_path.c_str());
    }

    /* Lists the names of every entry in the archive */
    std::vector<std::string> read_entry_names() {
        std::vector<std::string> names;
        mz_zip_file *file_info = nullptr;
        void *reader = mz_zip_reader_create();
        int32_t err = MZ_OK;

        EXPECT_NE(reader, nullptr);
        EXPECT_EQ(mz_zip_reader_open_file(reader, archive_path.c_str()), MZ_OK);

        err = mz_zip_reader_goto_first_entry(reader);
        while (err == MZ_OK) {
            EXPECT_EQ(mz_zip_reader_entry_get_info(reader, &file_info), MZ_OK);
            names.push_back(file_info->filename);
            err = mz_zip_reader_goto_next_entry(reader);
        }

        mz_zip_reader_close(reader);
        mz_zip_reader_delete(&reader);
        return names;
    }

    void *writer = nullptr;
    std::string root_path = "zip_writer_test";
    std::string entry_path = root_path + "/entry.txt";
    std::string archive_path = root_path + "/archive.zip";
};

TEST_F(zip_writer_test, skips_archive_stored_in_added_directory) {
    writer = mz_zip_writer_create();
    ASSERT_NE(writer, nullptr);
    mz_zip_writer_set_compress_method(writer, MZ_COMPRESS_METHOD_STORE);
    ASSERT_EQ(mz_zip_writer_open_file(writer, archive_path.c_str(), 0, 0), MZ_OK);

    /* Walk the directory as "." does, so the archive is reached by a different path */
    ASSERT_EQ(mz_zip_writer_add_path(writer, (root_path + "/.").c_str(), nullptr, 0, 1), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);
    mz_zip_writer_delete(&writer);

    EXPECT_EQ(read_entry_names(), std::vector<std::string>{"entry.txt"});
}

TEST_F(zip_writer_test, skips_archive_added_by_file) {
    writer = mz_zip_writer_create();
    ASSERT_NE(writer, nullptr);
    mz_zip_writer_set_compress_method(writer, MZ_COMPRESS_METHOD_STORE);
    ASSERT_EQ(mz_zip_writer_open_file(writer, archive_path.c_str(), 0, 0), MZ_OK);

    EXPECT_EQ(mz_zip_writer_add_file(writer, archive_path.c_str(), "archive.zip"), MZ_OK);
    ASSERT_EQ(mz_zip_writer_add_file(writer, entry_path.c_str(), "entry.txt"), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);
    mz_zip_writer_delete(&writer);

    EXPECT_EQ(read_entry_names(), std::vector<std::string>{"entry.txt"});
}

#if defined(HAVE_CRYPT_BACKEND) && defined(HAVE_WZAES)
TEST(zip_writer_hash, skips_encrypted_entries) {
    const char contents[] = "contents";
    const void *zip_buffer = nullptr;
    void *mem_stream = mz_stream_mem_create();
    void *writer = mz_zip_writer_create();
    void *reader = mz_zip_reader_create();
    mz_zip_file file_info = {};
    int64_t zip_buffer_length = 0;
    uint16_t algorithm = 0;
    uint16_t digest_size = 0;

    ASSERT_NE(mem_stream, nullptr);
    ASSERT_NE(writer, nullptr);
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_zip_writer_open(writer, mem_stream, 0), MZ_OK);

    mz_zip_writer_set_password(writer, "password");
    file_info.filename = "encrypted.txt";
    file_info.aes_version = MZ_AES_VERSION;
    ASSERT_EQ(mz_zip_writer_add_buffer(writer, contents, sizeof(contents), &file_info), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);

    mz_stream_mem_get_buffer(mem_stream, &zip_buffer);
    mz_stream_mem_get_buffer_length(mem_stream, &zip_buffer_length);
    ASSERT_EQ(mz_zip_reader_open_buffer(reader, (const uint8_t *)zip_buffer, zip_buffer_length, 0), MZ_OK);
    ASSERT_EQ(mz_zip_reader_goto_first_entry(reader), MZ_OK);
    EXPECT_EQ(mz_zip_reader_entry_get_first_hash(reader, &algorithm, &digest_size), MZ_EXIST_ERROR);

    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);
    mz_zip_writer_delete(&writer);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
}
#endif

class zip_writer_mem_test : public ::testing::Test {
  protected:
    void SetUp() override {
        source_stream = mz_stream_mem_create();
        target_stream = mz_stream_mem_create();
        ASSERT_NE(source_stream, nullptr);
        ASSERT_NE(target_stream, nullptr);
        ASSERT_EQ(mz_stream_mem_open(source_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
        ASSERT_EQ(mz_stream_mem_open(target_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    }

    void TearDown() override {
        mz_stream_mem_delete(&source_stream);
        mz_stream_mem_delete(&target_stream);
    }

    /* Writes an archive with the entry described by file_info followed by a plain entry */
    void write_entries(void *stream, mz_zip_file *file_info) {
        const char contents[] = "contents";
        void *writer = mz_zip_writer_create();
        mz_zip_file last = {};

        last.filename = "last.txt";

        ASSERT_NE(writer, nullptr);
        EXPECT_EQ(mz_zip_writer_open(writer, stream, 0), MZ_OK);
        EXPECT_EQ(mz_zip_writer_add_buffer(writer, (void *)contents, sizeof(contents), file_info), MZ_OK);
        EXPECT_EQ(mz_zip_writer_add_buffer(writer, (void *)contents, sizeof(contents), &last), MZ_OK);
        EXPECT_EQ(mz_zip_writer_close(writer), MZ_OK);
        mz_zip_writer_delete(&writer);
    }

    /* Checks that both entries are found and that the first one has the expected comment */
    void check_entries(void *stream, const std::string &comment) {
        mz_zip_file *file_info = nullptr;
        void *reader = mz_zip_reader_create();

        ASSERT_NE(reader, nullptr);
        EXPECT_EQ(mz_zip_reader_open(reader, stream), MZ_OK);
        EXPECT_EQ(mz_zip_reader_goto_first_entry(reader), MZ_OK);
        EXPECT_EQ(mz_zip_reader_entry_get_info(reader, &file_info), MZ_OK);
        if (file_info) {
            EXPECT_STREQ(file_info->filename, "first.txt");
            EXPECT_EQ(std::string(file_info->comment, file_info->comment_size), comment);
        }
        file_info = nullptr;
        EXPECT_EQ(mz_zip_reader_goto_next_entry(reader), MZ_OK);
        EXPECT_EQ(mz_zip_reader_entry_get_info(reader, &file_info), MZ_OK);
        if (file_info) {
            EXPECT_STREQ(file_info->filename, "last.txt");
        }
        EXPECT_EQ(mz_zip_reader_goto_next_entry(reader), MZ_END_OF_LIST);
        mz_zip_reader_close(reader);
        mz_zip_reader_delete(&reader);
    }

    void *source_stream = nullptr;
    void *target_stream = nullptr;
};

TEST_F(zip_writer_mem_test, copies_comment_with_embedded_null) {
    const std::string comment("ab\0cdef", 7);
    const std::string placeholder(comment.size(), 'x');
    const void *buffer = nullptr;
    int64_t length = 0;
    size_t pos = 0;
    void *reader = mz_zip_reader_create();
    void *writer = mz_zip_writer_create();
    mz_zip_file file_info = {};
    int32_t err = MZ_OK;

    ASSERT_NE(reader, nullptr);
    ASSERT_NE(writer, nullptr);

    file_info.filename = "first.txt";
    file_info.comment = placeholder.c_str();
    file_info.comment_size = (uint16_t)placeholder.size();
    write_entries(source_stream, &file_info);

    mz_stream_mem_get_buffer(source_stream, &buffer);
    mz_stream_mem_get_buffer_length(source_stream, &length);
    std::string archive((const char *)buffer, (size_t)length);
    pos = archive.find(placeholder);
    ASSERT_NE(pos, std::string::npos);
    archive.replace(pos, comment.size(), comment);

    ASSERT_EQ(mz_zip_reader_open_buffer(reader, (const uint8_t *)archive.data(), (int32_t)archive.size(), 0), MZ_OK);
    ASSERT_EQ(mz_zip_writer_open(writer, target_stream, 0), MZ_OK);
    err = mz_zip_reader_goto_first_entry(reader);
    while (err == MZ_OK) {
        EXPECT_EQ(mz_zip_writer_copy_from_reader(writer, reader), MZ_OK);
        err = mz_zip_reader_goto_next_entry(reader);
    }
    EXPECT_EQ(err, MZ_END_OF_LIST);
    EXPECT_EQ(mz_zip_writer_close(writer), MZ_OK);
    mz_zip_writer_delete(&writer);
    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);

    check_entries(target_stream, comment);
}

TEST_F(zip_writer_mem_test, ignores_sizes_of_missing_fields) {
    mz_zip_file file_info = {};

    file_info.filename = "first.txt";
    file_info.comment_size = UINT16_MAX;
    file_info.extrafield_size = UINT16_MAX;
    write_entries(target_stream, &file_info);

    check_entries(target_stream, "");
}

static int32_t get_large_disk_number(void *stream, int32_t prop, int64_t *value) {
    MZ_UNUSED(stream);
    if (prop != MZ_STREAM_PROP_DISK_NUMBER)
        return MZ_EXIST_ERROR;
    *value = UINT16_MAX;
    return MZ_OK;
}

TEST_F(zip_writer_mem_test, declares_zip64_disk_number) {
    mz_stream *stream = (mz_stream *)target_stream;
    mz_stream_vtbl *mem_vtbl = stream->vtbl;
    mz_stream_vtbl disk_vtbl = *mem_vtbl;
    mz_zip_file file_info = {};

    disk_vtbl.get_prop_int64 = get_large_disk_number;
    stream->vtbl = &disk_vtbl;
    file_info.filename = "first.txt";
    write_entries(target_stream, &file_info);
    stream->vtbl = mem_vtbl;

    check_entries(target_stream, "");
}
