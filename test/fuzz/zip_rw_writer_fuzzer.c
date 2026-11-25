/* zip_rw_writer_fuzzer.c - Fuzzer for the minizip-ng high level zip writer API.
   part of the minizip-ng project

   Copyright (C) 2026 Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

#include "mz.h"
#include "mz_strm.h"
#include "mz_strm_mem.h"
#include "mz_zip.h"
#include "mz_zip_rw.h"

#ifdef __cplusplus
extern "C" {
#endif

/***************************************************************************/

#define MZ_FUZZ_TEST_FILENAME "foo"
#define MZ_FUZZ_TEST_PWD      "test123"

/* Writer option bits consumed from the input */
#define MZ_FUZZ_BIT_AES    (1u << 0)
#define MZ_FUZZ_BIT_RAW    (1u << 1)
#define MZ_FUZZ_BIT_ZIP_CD (1u << 2)

/***************************************************************************/

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mz_zip_file file_info;
    void *fuzz_stream = NULL;
    void *stream = NULL;
    void *writer = NULL;
    const uint8_t *fuzz_buf = NULL;
    uint16_t value16 = 0;
    uint8_t value8 = 0;
    uint8_t opts = 0;
    int16_t compress_level = 0;
    int64_t fuzz_pos = 0;
    int64_t fuzz_length = 0;

    fuzz_stream = mz_stream_mem_create();
    if (!fuzz_stream)
        return 1;
    mz_stream_mem_set_buffer(fuzz_stream, (void *)data, (int64_t)size);

    memset(&file_info, 0, sizeof(file_info));

    file_info.flag = MZ_ZIP_FLAG_UTF8;
    if ((mz_stream_read_uint8(fuzz_stream, &value8) == MZ_OK) && (value8 < 0x08)) {
        if (mz_stream_read_uint16(fuzz_stream, &value16) == MZ_OK)
            file_info.flag = value16;
    }
    file_info.compression_method = MZ_COMPRESS_METHOD_DEFLATE;
    if ((mz_stream_read_uint8(fuzz_stream, &value8) == MZ_OK) && (value8 < 0x08)) {
        file_info.compression_method = MZ_COMPRESS_METHOD_STORE;
    } else if ((mz_stream_read_uint8(fuzz_stream, &value8) == MZ_OK) && (value8 < 0x08)) {
        if (mz_stream_read_uint16(fuzz_stream, &value16) == MZ_OK)
            file_info.compression_method = value16;
    }

    if ((mz_stream_read_uint8(fuzz_stream, &value8) == MZ_OK) && (value8 < 0x08)) {
        if (mz_stream_read_uint16(fuzz_stream, &value16) == MZ_OK)
            file_info.zip64 = value16;
    }

    file_info.filename = MZ_FUZZ_TEST_FILENAME;
    file_info.filename_size = (uint16_t)strlen(MZ_FUZZ_TEST_FILENAME);

    compress_level = MZ_COMPRESS_LEVEL_DEFAULT;
    if ((mz_stream_read_uint8(fuzz_stream, &value8) == MZ_OK) && (value8 < 0x08)) {
        if (mz_stream_read_uint16(fuzz_stream, &value16) == MZ_OK)
            compress_level = value16;
    }

    if (mz_stream_read_uint8(fuzz_stream, &opts) != MZ_OK)
        opts = 0;

    mz_stream_mem_get_buffer_at_current(fuzz_stream, (const void **)&fuzz_buf);
    fuzz_pos = mz_stream_tell(fuzz_stream);
    mz_stream_mem_get_buffer_length(fuzz_stream, &fuzz_length);

    writer = mz_zip_writer_create();
    if (!writer) {
        mz_stream_mem_delete(&fuzz_stream);
        return 1;
    }

    mz_zip_writer_set_compress_method(writer, file_info.compression_method);
    mz_zip_writer_set_compress_level(writer, compress_level);
    if (opts & MZ_FUZZ_BIT_AES) {
        mz_zip_writer_set_aes(writer, 1);
        /* mz_zip_writer_set_aes does not reach entries added through
           mz_zip_writer_add_buffer: the entry must declare AES itself
           or mz_zip.c picks the non-AES crypt stream (aes_version 0). */
        if (file_info.flag & MZ_ZIP_FLAG_ENCRYPTED)
            file_info.aes_version = MZ_AES_VERSION;
    }
    if (opts & MZ_FUZZ_BIT_ZIP_CD)
        mz_zip_writer_set_zip_cd(writer, 1);
    if (file_info.flag & MZ_ZIP_FLAG_ENCRYPTED)
        mz_zip_writer_set_password(writer, MZ_FUZZ_TEST_PWD);
    if (opts & MZ_FUZZ_BIT_RAW)
        mz_zip_writer_set_raw(writer, 1);

    stream = mz_stream_mem_create();
    if (stream && mz_stream_mem_open(stream, NULL,
            MZ_OPEN_MODE_CREATE | MZ_OPEN_MODE_WRITE) == MZ_OK) {
        if (mz_zip_writer_open(writer, stream, 0) == MZ_OK) {
            mz_zip_writer_add_buffer(writer, fuzz_buf,
                (int32_t)(fuzz_length - fuzz_pos), &file_info);
            mz_zip_writer_close(writer);
        }
        mz_stream_mem_delete(&stream);
    }

    mz_zip_writer_delete(&writer);

    mz_stream_mem_delete(&fuzz_stream);

    return 0;
}

/***************************************************************************/

#ifdef __cplusplus
}
#endif

