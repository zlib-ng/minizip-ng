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

static int32_t open_entry(const mz_zip_file *file_info) {
    void *mem_stream = mz_stream_mem_create();
    void *zip = mz_zip_create();
    int32_t err = MZ_OK;

    EXPECT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    EXPECT_EQ(mz_zip_open(zip, mem_stream, MZ_OPEN_MODE_WRITE | MZ_OPEN_MODE_CREATE), MZ_OK);
    err = mz_zip_entry_write_open(zip, file_info, 0, 1, nullptr);

    mz_zip_close(zip);
    mz_zip_delete(&zip);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
    return err;
}

TEST(zip_writer_limits, rejects_directory_name_over_16bit_limit) {
    mz_zip_file file_info = {};
    std::string name(UINT16_MAX, 'a');

    /* The slash appended to directory names pushes the length past the limit */
    file_info.filename = name.c_str();
    file_info.external_fa = 0x10;
    EXPECT_EQ(open_entry(&file_info), MZ_PARAM_ERROR);

    name.pop_back();
    file_info.filename = name.c_str();
    EXPECT_EQ(open_entry(&file_info), MZ_OK);
}

TEST(zip_writer_limits, rejects_extrafield_over_16bit_limit) {
    mz_zip_file file_info = {};
    std::vector<uint8_t> extrafield(UINT16_MAX);

    /* One record of type 0x9999 that fills the whole extra field */
    extrafield[0] = 0x99;
    extrafield[1] = 0x99;
    extrafield[2] = 0xfb;
    extrafield[3] = 0xff;

    file_info.filename = "entry.txt";
    file_info.extrafield = extrafield.data();
    file_info.extrafield_size = UINT16_MAX;
    file_info.zip64 = MZ_ZIP64_DISABLE;
    EXPECT_EQ(open_entry(&file_info), MZ_OK);

    file_info.zip64 = MZ_ZIP64_FORCE;
    EXPECT_EQ(open_entry(&file_info), MZ_PARAM_ERROR);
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
