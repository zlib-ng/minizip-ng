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
#include "mz_strm_os.h"
#include "mz_zip.h"
#include "mz_zip_rw.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>

#if !defined(_WIN32)
#  include <sys/stat.h>
#  include <unistd.h>
#endif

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
#endif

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

/* ZIP record signatures (internal to mz_zip.c, restated here for the test) */
#define TEST_MAGIC_CENTRALHEADER 0x02014b50
#define TEST_MAGIC_ENDHEADER 0x06054b50
#define TEST_MAGIC_ENDHEADER64 0x06064b50
#define TEST_MAGIC_ENDLOCHEADER64 0x07064b50

namespace {

/* Counting callbacks for mz_stream_copy_stream: source serves zeros virtually,
   sink only counts. No large allocation. */
struct copy_counter {
    int64_t total = 0;
};

int32_t counting_read(void *stream, void *buf, int32_t size) {
    copy_counter *counter = (copy_counter *)stream;
    memset(buf, 0, (size_t)size);
    counter->total += size;
    return size;
}

int32_t counting_write(void *stream, const void *buf, int32_t size) {
    copy_counter *counter = (copy_counter *)stream;
    (void)buf;
    counter->total += size;
    return size;
}

/* Wrapper stream delegating to a base stream. Reads that start inside the
   central-directory region fail once more than `fail_after` bytes have been
   served from that region. EOCD reads (offsets >= cd_region_end) always pass. */
struct cd_fail_stream {
    mz_stream stream;
    void *base = nullptr;
    int64_t cd_region_end = 0;
    int64_t fail_after = INT64_MAX;
    int64_t cd_bytes_served = 0;
};

int32_t cd_fail_open(void *stream, const char *path, int32_t mode) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_open(fail->base, path, mode);
}

int32_t cd_fail_is_open(void *stream) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_is_open(fail->base);
}

int32_t cd_fail_read(void *stream, void *buf, int32_t size) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    int64_t pos = mz_stream_tell(fail->base);
    int32_t read = 0;

    if (pos >= 0 && pos < fail->cd_region_end && fail->cd_bytes_served > fail->fail_after)
        return MZ_STREAM_ERROR;

    read = mz_stream_read(fail->base, buf, size);
    if (read > 0 && pos >= 0 && pos < fail->cd_region_end)
        fail->cd_bytes_served += read;
    return read;
}

int32_t cd_fail_write(void *stream, const void *buf, int32_t size) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_write(fail->base, buf, size);
}

int64_t cd_fail_tell(void *stream) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_tell(fail->base);
}

int32_t cd_fail_seek(void *stream, int64_t offset, int32_t origin) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_seek(fail->base, offset, origin);
}

int32_t cd_fail_close(void *stream) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_close(fail->base);
}

int32_t cd_fail_error(void *stream) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_error(fail->base);
}

int32_t cd_fail_get_prop_int64(void *stream, int32_t prop, int64_t *value) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_get_prop_int64(fail->base, prop, value);
}

int32_t cd_fail_set_prop_int64(void *stream, int32_t prop, int64_t value) {
    cd_fail_stream *fail = (cd_fail_stream *)stream;
    return mz_stream_set_prop_int64(fail->base, prop, value);
}

mz_stream_vtbl cd_fail_vtbl = {cd_fail_open,  cd_fail_is_open, cd_fail_read,  cd_fail_write,
                               cd_fail_tell,  cd_fail_seek,    cd_fail_close, cd_fail_error,
                               nullptr,       nullptr,         cd_fail_get_prop_int64,
                               cd_fail_set_prop_int64};

/* Write a sparse ZIP64 archive whose central directory is `cd_size` bytes of
   zeros (central-header magic at offset 0) with zero entries. */
int32_t write_sparse_zip64(const char *path, int64_t cd_size) {
    void *stream = mz_stream_os_create();
    int32_t err = MZ_OK;

    if (!stream)
        return MZ_MEM_ERROR;

    err = mz_stream_open(stream, path, MZ_OPEN_MODE_CREATE | MZ_OPEN_MODE_WRITE);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, TEST_MAGIC_CENTRALHEADER);
    /* Extend sparsely to cd_size */
    if (err == MZ_OK)
        err = mz_stream_seek(stream, cd_size - 1, MZ_SEEK_SET);
    if (err == MZ_OK)
        err = mz_stream_write_uint8(stream, 0);

    /* ZIP64 end of central directory record (56 bytes) */
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, TEST_MAGIC_ENDHEADER64);
    if (err == MZ_OK)
        err = mz_stream_write_uint64(stream, 44);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, 45);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, 45);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_uint64(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_uint64(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_int64(stream, cd_size);
    if (err == MZ_OK)
        err = mz_stream_write_int64(stream, 0);

    /* ZIP64 end of central directory locator (20 bytes) */
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, TEST_MAGIC_ENDLOCHEADER64);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_int64(stream, cd_size);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, 1);

    /* End of central directory record with ZIP64 sentinel fields (22 bytes) */
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, TEST_MAGIC_ENDHEADER);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, 0);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, UINT16_MAX);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, UINT16_MAX);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, UINT32_MAX);
    if (err == MZ_OK)
        err = mz_stream_write_uint32(stream, UINT32_MAX);
    if (err == MZ_OK)
        err = mz_stream_write_uint16(stream, 0);

    mz_stream_close(stream);
    mz_stream_os_delete(&stream);
    return err;
}

} // namespace

TEST(zip_stream_copy, copies_beyond_int32_max) {
    copy_counter source;
    copy_counter sink;
    const int64_t len = (int64_t)INT32_MAX + 16;

    EXPECT_EQ(mz_stream_copy_stream(&sink, counting_write, &source, counting_read, len), MZ_OK);
    EXPECT_EQ(source.total, len);
    EXPECT_EQ(sink.total, len);
}

TEST(zip_append_cd_size, truncated_copy_is_not_silent) {
    /* cd_size = 2^32 + 16 truncates to 16 through (int32_t): before the fix the
       APPEND copy moved 16 bytes, returned MZ_OK, and the archive opened with a
       16-byte central directory in memory. After the fix the copy attempts the
       full int64 length and surfaces the injected read error. */
    const char *path = "cd_size_truncation_test.zip";
    const int64_t cd_size = (int64_t)UINT32_MAX + 17;
    cd_fail_stream fail;
    void *zip = nullptr;
    int32_t err = MZ_OK;

    ASSERT_EQ(write_sparse_zip64(path, cd_size), MZ_OK);

    memset(&fail, 0, sizeof(fail));
    fail.stream.vtbl = &cd_fail_vtbl;
    fail.base = mz_stream_os_create();
    fail.cd_region_end = cd_size;
    fail.fail_after = 1024 * 1024;
    ASSERT_NE(fail.base, nullptr);

    zip = mz_zip_create();
    ASSERT_NE(zip, nullptr);
    ASSERT_EQ(mz_stream_open(&fail, path, MZ_OPEN_MODE_READWRITE | MZ_OPEN_MODE_APPEND), MZ_OK);

    err = mz_zip_open(zip, &fail, MZ_OPEN_MODE_READWRITE | MZ_OPEN_MODE_APPEND);
    EXPECT_NE(err, MZ_OK);

    mz_zip_close(zip);
    mz_zip_delete(&zip);
    mz_stream_close(&fail);
    mz_stream_os_delete(&fail.base);
    mz_os_unlink(path);
}

TEST(zip_append_cd_size, moderate_cd_copies_fully) {
    const char *path = "cd_size_moderate_test.zip";
    const int64_t cd_size = 1024 * 1024;
    cd_fail_stream fail;
    void *zip = nullptr;
    void *cd_mem_stream = nullptr;
    uint32_t signature = 0;

    ASSERT_EQ(write_sparse_zip64(path, cd_size), MZ_OK);

    memset(&fail, 0, sizeof(fail));
    fail.stream.vtbl = &cd_fail_vtbl;
    fail.base = mz_stream_os_create();
    fail.cd_region_end = cd_size;
    fail.fail_after = INT64_MAX;
    ASSERT_NE(fail.base, nullptr);

    zip = mz_zip_create();
    ASSERT_NE(zip, nullptr);
    ASSERT_EQ(mz_stream_open(&fail, path, MZ_OPEN_MODE_READWRITE | MZ_OPEN_MODE_APPEND), MZ_OK);
    ASSERT_EQ(mz_zip_open(zip, &fail, MZ_OPEN_MODE_READWRITE | MZ_OPEN_MODE_APPEND), MZ_OK);

    ASSERT_EQ(mz_zip_get_cd_mem_stream(zip, &cd_mem_stream), MZ_OK);
    ASSERT_NE(cd_mem_stream, nullptr);
    ASSERT_EQ(mz_stream_seek(cd_mem_stream, 0, MZ_SEEK_END), MZ_OK);
    EXPECT_EQ(mz_stream_tell(cd_mem_stream), cd_size);
    ASSERT_EQ(mz_stream_seek(cd_mem_stream, 0, MZ_SEEK_SET), MZ_OK);
    ASSERT_EQ(mz_stream_read_uint32(cd_mem_stream, &signature), MZ_OK);
    EXPECT_EQ(signature, (uint32_t)TEST_MAGIC_CENTRALHEADER);

    mz_zip_close(zip);
    mz_zip_delete(&zip);
    mz_stream_close(&fail);
    mz_stream_os_delete(&fail.base);
    mz_os_unlink(path);
}
