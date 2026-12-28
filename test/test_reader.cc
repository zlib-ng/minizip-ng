/* test_reader.cc - Test zip reader functionality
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

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>

#if !defined(_WIN32)
#  include <sys/stat.h>
#  include <unistd.h>
#endif

TEST(zip_reader, rejects_out_of_bounds_eocd_offset) {
    /* The central directory offset has to be over 2 GB, which is past the end of the 22-byte input */
    const uint8_t zip_buffer[] = {0x50, 0x4b, 0x05, 0x06, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                  0x00, 0xe8, 0xff, 0xff, 0xff, 0x40, 0x00, 0x00, 0x80, 0x00, 0x00};
    void *reader = mz_zip_reader_create();

    ASSERT_NE(reader, nullptr);
    EXPECT_NE(mz_zip_reader_open_buffer(reader, zip_buffer, (int32_t)sizeof(zip_buffer), 1), MZ_OK);

    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);
}

#ifdef HAVE_CRYPT_BACKEND
TEST(zip_reader_hash, rejects_oversized_digest) {
    const uint8_t hash_extrafield[] = {
        0x51,         0x1a, 0x04, 0x00, /* Hash extra-field header and payload size. */
        MZ_HASH_SHA1, 0x00, 0x01, 0x01  /* SHA-1 with a claimed 257-byte digest. */
    };
    const void *zip_buffer = nullptr;
    void *mem_stream = mz_stream_mem_create();
    void *writer = mz_zip_writer_create();
    void *reader = mz_zip_reader_create();
    mz_zip_file file_info = {};
    int64_t zip_buffer_length = 0;

    ASSERT_NE(mem_stream, nullptr);
    ASSERT_NE(writer, nullptr);
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_zip_writer_open(writer, mem_stream, 0), MZ_OK);

    file_info.filename = "oversized-hash/";
    file_info.version_madeby = (MZ_HOST_SYSTEM_UNIX << 8) | MZ_VERSION_MADEBY_ZIP_VERSION;
    file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    file_info.external_fa = (uint32_t)(0040755 << 16);
    file_info.extrafield = hash_extrafield;
    file_info.extrafield_size = sizeof(hash_extrafield);
    ASSERT_EQ(mz_zip_writer_add_info(writer, nullptr, nullptr, &file_info), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);

    mz_stream_mem_get_buffer(mem_stream, &zip_buffer);
    mz_stream_mem_get_buffer_length(mem_stream, &zip_buffer_length);
    ASSERT_EQ(mz_zip_reader_open_buffer(reader, (const uint8_t *)zip_buffer, zip_buffer_length, 1), MZ_OK);
    ASSERT_EQ(mz_zip_reader_goto_first_entry(reader), MZ_OK);
    EXPECT_EQ(mz_zip_reader_entry_open(reader), MZ_FORMAT_ERROR);
    EXPECT_EQ(mz_zip_reader_entry_open(reader), MZ_FORMAT_ERROR);

    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);
    mz_zip_writer_delete(&writer);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
}

TEST(zip_reader_hash, close_without_entry_close_releases_hash) {
    const void *zip_buffer = nullptr;
    void *mem_stream = mz_stream_mem_create();
    void *writer = mz_zip_writer_create();
    void *reader = mz_zip_reader_create();
    mz_zip_file file_info = {};
    int64_t zip_buffer_length = 0;

    ASSERT_NE(mem_stream, nullptr);
    ASSERT_NE(writer, nullptr);
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_zip_writer_open(writer, mem_stream, 0), MZ_OK);

    file_info.filename = "contents.txt";
    file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    file_info.uncompressed_size = 5;
    ASSERT_EQ(mz_zip_writer_entry_open(writer, &file_info), MZ_OK);
    ASSERT_EQ(mz_zip_writer_entry_write(writer, "hello", 5), 5);
    ASSERT_EQ(mz_zip_writer_entry_close(writer), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);

    mz_stream_mem_get_buffer(mem_stream, &zip_buffer);
    mz_stream_mem_get_buffer_length(mem_stream, &zip_buffer_length);
    ASSERT_EQ(mz_zip_reader_open_buffer(reader, (const uint8_t *)zip_buffer, zip_buffer_length, 1), MZ_OK);
    ASSERT_EQ(mz_zip_reader_goto_first_entry(reader), MZ_OK);
    ASSERT_EQ(mz_zip_reader_entry_open(reader), MZ_OK);

    /* Closing the reader without closing the entry must release the hash.
       LeakSanitizer in the sanitizer builds reports the regression. */
    EXPECT_EQ(mz_zip_reader_close(reader), MZ_OK);

    mz_zip_reader_delete(&reader);
    mz_zip_writer_delete(&writer);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
}
#endif

TEST(zip_reader, hash_apis_reject_after_close) {
    const void *zip_buffer = nullptr;
    void *mem_stream = mz_stream_mem_create();
    void *writer = mz_zip_writer_create();
    void *reader = mz_zip_reader_create();
    mz_zip_file file_info = {};
    int64_t zip_buffer_length = 0;
    uint16_t algorithm = 0;
    uint16_t digest_size = 0;
    uint8_t digest[32] = {0};

    ASSERT_NE(mem_stream, nullptr);
    ASSERT_NE(writer, nullptr);
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_zip_writer_open(writer, mem_stream, 0), MZ_OK);

    file_info.filename = "contents.txt";
    file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    file_info.uncompressed_size = 5;
    ASSERT_EQ(mz_zip_writer_entry_open(writer, &file_info), MZ_OK);
    ASSERT_EQ(mz_zip_writer_entry_write(writer, "hello", 5), 5);
    ASSERT_EQ(mz_zip_writer_entry_close(writer), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);

    mz_stream_mem_get_buffer(mem_stream, &zip_buffer);
    mz_stream_mem_get_buffer_length(mem_stream, &zip_buffer_length);
    ASSERT_EQ(mz_zip_reader_open_buffer(reader, (const uint8_t *)zip_buffer, zip_buffer_length, 1), MZ_OK);
    ASSERT_EQ(mz_zip_reader_goto_first_entry(reader), MZ_OK);
    ASSERT_EQ(mz_zip_reader_close(reader), MZ_OK);

    /* file_info pointed into the deleted zip handle; the hash helpers must
       reject the closed reader instead of reading freed memory. */
    EXPECT_EQ(mz_zip_reader_entry_get_first_hash(reader, &algorithm, &digest_size), MZ_PARAM_ERROR);
    EXPECT_EQ(mz_zip_reader_entry_get_hash(reader, MZ_HASH_SHA256, digest, (int32_t)sizeof(digest)), MZ_PARAM_ERROR);

    mz_zip_reader_delete(&reader);
    mz_zip_writer_delete(&writer);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
}

#if defined(HAVE_PKCRYPT) || defined(HAVE_WZAES)
static void test_altered_encrypted_entry(uint16_t aes_version) {
    const char contents[] = "contents that must not change";
    char buf[sizeof(contents)];
    const void *zip_buffer = nullptr;
    void *mem_stream = mz_stream_mem_create();
    void *zip = mz_zip_create();
    mz_zip_file file_info = {};
    int64_t zip_buffer_length = 0;
    int64_t data_offset = 0;

    ASSERT_NE(mem_stream, nullptr);
    ASSERT_NE(zip, nullptr);
    ASSERT_EQ(mz_stream_mem_open(mem_stream, nullptr, MZ_OPEN_MODE_CREATE), MZ_OK);
    ASSERT_EQ(mz_zip_open(zip, mem_stream, MZ_OPEN_MODE_WRITE), MZ_OK);

    file_info.filename = "contents.txt";
    file_info.modified_date = time(nullptr);
    file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    file_info.aes_version = aes_version;
    ASSERT_EQ(mz_zip_entry_write_open(zip, &file_info, 0, 0, "password"), MZ_OK);
    data_offset = mz_stream_tell(mem_stream);
    ASSERT_EQ(mz_zip_entry_write(zip, contents, sizeof(contents)), (int32_t)sizeof(contents));
    ASSERT_EQ(mz_zip_entry_close(zip), MZ_OK);
    ASSERT_EQ(mz_zip_close(zip), MZ_OK);

    mz_stream_mem_get_buffer(mem_stream, &zip_buffer);
    mz_stream_mem_get_buffer_length(mem_stream, &zip_buffer_length);
    ASSERT_LT(data_offset, zip_buffer_length);
    ((uint8_t *)zip_buffer)[data_offset] ^= 1;

    ASSERT_EQ(mz_zip_open(zip, mem_stream, MZ_OPEN_MODE_READ), MZ_OK);
    ASSERT_EQ(mz_zip_goto_first_entry(zip), MZ_OK);
    ASSERT_EQ(mz_zip_entry_read_open(zip, 0, "password"), MZ_OK);
    EXPECT_EQ(mz_zip_entry_read(zip, buf, sizeof(buf)), (int32_t)sizeof(buf));
    EXPECT_EQ(mz_zip_entry_close(zip), MZ_CRC_ERROR);

    mz_zip_close(zip);
    mz_zip_delete(&zip);
    mz_stream_mem_close(mem_stream);
    mz_stream_mem_delete(&mem_stream);
}
#endif

#ifdef HAVE_PKCRYPT
TEST(zip_entry_crypt, rejects_altered_pkcrypt_data) {
    test_altered_encrypted_entry(0);
}
#endif

#ifdef HAVE_WZAES
TEST(zip_entry_crypt, rejects_altered_aes1_data) {
    test_altered_encrypted_entry(1);
}

TEST(zip_entry_crypt, rejects_altered_aes2_data) {
    test_altered_encrypted_entry(2);
}
#endif

#if !defined(_WIN32) && defined(HAVE_SYMLINK)

class zip_reader_symlink_test : public ::testing::Test {
  protected:
    void SetUp() override {
        char temp_path[] = "/tmp/minizip-extract-test-XXXXXX";
        char *root = nullptr;
        mz_zip_file file_info;

        original_directory = getcwd(nullptr, 0);
        ASSERT_NE(original_directory, nullptr);

        root = mkdtemp(temp_path);
        ASSERT_NE(root, nullptr);

        root_path = root;
        archive = root_path + "/archive.zip";
        destination = root_path + "/destination";
        outside = root_path + "/outside";
        pivot = destination + "/pivot";
        escaped_directory = outside + "/newdir";

        memset(&file_info, 0, sizeof(file_info));
        file_info.filename = "pivot/newdir/";
        file_info.version_madeby = MZ_VERSION_MADEBY;
        file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
        file_info.flag = MZ_ZIP_FLAG_UTF8;

        writer = mz_zip_writer_create();
        ASSERT_NE(writer, nullptr);
        ASSERT_EQ(mz_zip_writer_open_file(writer, archive.c_str(), 0, 0), MZ_OK);
        ASSERT_EQ(mz_zip_writer_add_info(writer, nullptr, nullptr, &file_info), MZ_OK);
        ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);
        mz_zip_writer_delete(&writer);

        ASSERT_EQ(mkdir(destination.c_str(), 0755), 0);
        ASSERT_EQ(mkdir(outside.c_str(), 0755), 0);
        ASSERT_EQ(symlink("../outside", pivot.c_str()), 0);
    }

    void TearDown() override {
        if (reader) {
            mz_zip_reader_close(reader);
            mz_zip_reader_delete(&reader);
        }
        if (writer) {
            mz_zip_writer_close(writer);
            mz_zip_writer_delete(&writer);
        }
        if (original_directory) {
            chdir(original_directory);
            free(original_directory);
        }

        unlink(pivot.c_str());
        unlink(archive.c_str());
        rmdir(escaped_directory.c_str());
        rmdir(outside.c_str());
        rmdir(destination.c_str());
        rmdir(root_path.c_str());
    }

    void *reader = nullptr;
    void *writer = nullptr;
    char *original_directory = nullptr;
    std::string root_path;
    std::string archive;
    std::string destination;
    std::string outside;
    std::string pivot;
    std::string escaped_directory;
};

TEST_F(zip_reader_symlink_test, rejects_directory_entry_with_destination) {
    reader = mz_zip_reader_create();
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_zip_reader_open_file(reader, archive.c_str()), MZ_OK);

    EXPECT_NE(mz_zip_reader_save_all(reader, destination.c_str()), MZ_OK);
    EXPECT_NE(mz_os_is_dir(escaped_directory.c_str()), MZ_OK);
}

TEST_F(zip_reader_symlink_test, rejects_directory_entry_without_destination) {
    reader = mz_zip_reader_create();
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_zip_reader_open_file(reader, archive.c_str()), MZ_OK);
    ASSERT_EQ(chdir(destination.c_str()), 0);

    EXPECT_NE(mz_zip_reader_save_all(reader, nullptr), MZ_OK);
    EXPECT_NE(mz_os_is_dir(escaped_directory.c_str()), MZ_OK);
}

class zip_reader_confinement_test : public ::testing::Test {
  protected:
    void SetUp() override {
        char temp_path[] = "/tmp/minizip-confine-test-XXXXXX";
        char *root = nullptr;

        original_directory = getcwd(nullptr, 0);
        ASSERT_NE(original_directory, nullptr);

        root = mkdtemp(temp_path);
        ASSERT_NE(root, nullptr);

        root_path = root;
        archive = root_path + "/archive.zip";
        destination = root_path + "/destination";
        outside = root_path + "/outside";

        ASSERT_EQ(mkdir(destination.c_str(), 0755), 0);
        ASSERT_EQ(mkdir(outside.c_str(), 0755), 0);
    }

    void TearDown() override {
        if (reader) {
            mz_zip_reader_close(reader);
            mz_zip_reader_delete(&reader);
        }
        if (original_directory) {
            chdir(original_directory);
            free(original_directory);
        }
        /* Extraction may create a nested tree under the destination, so remove it recursively */
        std::string command = "rm -rf " + root_path;
        (void)system(command.c_str());
    }

    /* Write a single stored entry with the given name and contents */
    void write_entry(const char *filename, const char *contents) {
        mz_zip_file file_info;
        void *writer = mz_zip_writer_create();
        ASSERT_NE(writer, nullptr);

        memset(&file_info, 0, sizeof(file_info));
        file_info.filename = filename;
        file_info.version_madeby = MZ_VERSION_MADEBY;
        file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
        file_info.flag = MZ_ZIP_FLAG_UTF8;

        ASSERT_EQ(mz_zip_writer_open_file(writer, archive.c_str(), 0, 0), MZ_OK);
        ASSERT_EQ(mz_zip_writer_add_buffer(writer, (void *)contents, (int32_t)strlen(contents), &file_info), MZ_OK);
        ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);
        mz_zip_writer_delete(&writer);
    }

    void *reader = nullptr;
    char *original_directory = nullptr;
    std::string root_path;
    std::string archive;
    std::string destination;
    std::string outside;
};

TEST_F(zip_reader_confinement_test, does_not_write_through_dangling_symlink) {
    std::string planted = destination + "/link_name";
    std::string escaped = outside + "/pwned.txt";

    /* Pre-plant a dangling symlink whose target does not yet exist */
    ASSERT_EQ(symlink(escaped.c_str(), planted.c_str()), 0);

    write_entry("link_name", "escape");

    reader = mz_zip_reader_create();
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_zip_reader_open_file(reader, archive.c_str()), MZ_OK);
    EXPECT_EQ(mz_zip_reader_save_all(reader, destination.c_str()), MZ_OK);

    /* Extraction must not follow the symlink to write outside the destination */
    EXPECT_NE(mz_os_file_exists(escaped.c_str()), MZ_OK);
    EXPECT_NE(mz_os_is_symlink(planted.c_str()), MZ_OK);
    EXPECT_EQ(mz_os_file_exists(planted.c_str()), MZ_OK);

    unlink(planted.c_str());
    unlink(archive.c_str());
}

/* A drive-letter-shaped prefix combined with doubled separators must not
   escape the destination either (#1044) */
TEST_F(zip_reader_confinement_test, rejects_doubled_separator_drive_escape) {
    write_entry("//:/../pwned.txt", "escape");

    reader = mz_zip_reader_create();
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_zip_reader_open_file(reader, archive.c_str()), MZ_OK);
    EXPECT_EQ(mz_zip_reader_save_all(reader, destination.c_str()), MZ_OK);
    std::string escaped = outside + "/pwned.txt";
    EXPECT_NE(mz_os_file_exists(escaped.c_str()), MZ_OK);
    /* Confirm the entry actually resolved inside the destination, not just
       that it avoided the specific escape path above */
    std::string expected = destination + "/pwned.txt";
    EXPECT_EQ(mz_os_file_exists(expected.c_str()), MZ_OK);
    unlink(expected.c_str());
    unlink(archive.c_str());
}
#endif

#if !defined(_WIN32)
/* A crafted archive must not produce a setuid file on extraction */
TEST(zip_reader_attribs, strips_setuid_bits) {
    char destination[] = "/tmp/minizip-attribs-test-XXXXXX";
    ASSERT_NE(mkdtemp(destination), nullptr);

    std::string archive = std::string(destination) + "/archive.zip";
    std::string extracted = std::string(destination) + "/setuid_entry";

    mz_zip_file file_info;
    memset(&file_info, 0, sizeof(file_info));
    file_info.filename = "setuid_entry";
    file_info.version_madeby = (MZ_HOST_SYSTEM_UNIX << 8) | MZ_VERSION_MADEBY_ZIP_VERSION;
    file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    file_info.flag = MZ_ZIP_FLAG_UTF8;
    file_info.external_fa = (uint32_t)((S_ISUID | S_ISGID | S_ISVTX | 0755) << 16);

    void *writer = mz_zip_writer_create();
    ASSERT_NE(writer, nullptr);
    ASSERT_EQ(mz_zip_writer_open_file(writer, archive.c_str(), 0, 0), MZ_OK);
    ASSERT_EQ(mz_zip_writer_add_buffer(writer, (void *)"data", 4, &file_info), MZ_OK);
    ASSERT_EQ(mz_zip_writer_close(writer), MZ_OK);
    mz_zip_writer_delete(&writer);

    void *reader = mz_zip_reader_create();
    ASSERT_NE(reader, nullptr);
    ASSERT_EQ(mz_zip_reader_open_file(reader, archive.c_str()), MZ_OK);
    EXPECT_EQ(mz_zip_reader_save_all(reader, destination), MZ_OK);
    mz_zip_reader_close(reader);
    mz_zip_reader_delete(&reader);

    struct stat entry_stat;
    memset(&entry_stat, 0, sizeof(entry_stat));
    ASSERT_EQ(stat(extracted.c_str(), &entry_stat), 0);

    /* The special bits are stripped while the ordinary permission bits are kept */
    EXPECT_EQ(entry_stat.st_mode & (S_ISUID | S_ISGID | S_ISVTX), 0u);
    EXPECT_EQ(entry_stat.st_mode & 0777, 0755u);

    unlink(extracted.c_str());
    unlink(archive.c_str());
    rmdir(destination);
}
#endif

TEST(zip_extrafield, respects_max_seek_and_zero_length_fields) {
    /* Two 4-byte zero-length extra fields followed by target type 0x9999 at offset 8. */
    uint8_t ef_buf[12] = {
        0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x99, 0x99, 0x00, 0x00,
    };
    void *mem = mz_stream_mem_create();
    uint16_t found_len = 0xffff;

    ASSERT_NE(mem, nullptr);
    mz_stream_mem_set_buffer(mem, ef_buf, (int64_t)sizeof(ef_buf));

    /* INT32_MAX must not overflow when skipping zero-length fields. */
    EXPECT_EQ(mz_zip_extrafield_find(mem, 0x9999, INT32_MAX, &found_len), MZ_OK);
    EXPECT_EQ(found_len, 0u);

    /* A field starting at offset 8 lies outside max_seek = 8. */
    ASSERT_EQ(mz_stream_mem_seek(mem, 0, MZ_SEEK_SET), MZ_OK);
    EXPECT_EQ(mz_zip_extrafield_find(mem, 0x9999, 8, &found_len), MZ_EXIST_ERROR);

    /* A field starting at offset 4 lies within max_seek = 8. */
    ASSERT_EQ(mz_stream_mem_seek(mem, 0, MZ_SEEK_SET), MZ_OK);
    EXPECT_EQ(mz_zip_extrafield_find(mem, 0x0002, 8, &found_len), MZ_OK);
    EXPECT_EQ(found_len, 0u);

    mz_stream_mem_delete(&mem);
}
