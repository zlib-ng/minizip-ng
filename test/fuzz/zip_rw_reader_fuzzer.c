/* zip_rw_reader_fuzzer.c - Fuzzer for the minizip-ng high level zip reader API.
   part of the minizip-ng project

   Copyright (C) 2026 Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

#include "mz.h"
#include "mz_strm.h"
#include "mz_zip.h"
#include "mz_zip_rw.h"

#ifdef __cplusplus
extern "C" {
#endif

/***************************************************************************/

#define MZ_FUZZ_TEST_PWD        "test123"
#define MZ_FUZZ_TEST_FILENAME   "foo"
#define MZ_FUZZ_TEST_FILENAMEUC "FOO"

/***************************************************************************/

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mz_zip_file *file_info = NULL;
    void *reader = NULL;
    const char *archive_comment = NULL;
    char buffer[1024];
    uint16_t hash_algorithm = 0;
    uint16_t hash_digest_size = 0;
    uint8_t hash_digest[MZ_HASH_MAX_SIZE];
    uint8_t raw = 0;
    uint8_t zip_cd = 0;
    int32_t err = MZ_OK;

    reader = mz_zip_reader_create();
    if (!reader)
        return 1;

    mz_zip_reader_set_recover(reader, (size & 0xE0) == 0xE0);
#if defined(HAVE_PKCRYPT) || defined(HAVE_WZAES)
    mz_zip_reader_set_password(reader, MZ_FUZZ_TEST_PWD);
#endif

    if (mz_zip_reader_open_buffer(reader, data, (int32_t)size, 0) == MZ_OK) {
        /* Some archive properties that are non-fatal for reading the archive. */
        mz_zip_reader_get_comment(reader, &archive_comment);
        mz_zip_reader_get_raw(reader, &raw);
        mz_zip_reader_get_zip_cd(reader, &zip_cd);

        err = mz_zip_reader_goto_first_entry(reader);
        while (err == MZ_OK) {
            err = mz_zip_reader_entry_get_info(reader, &file_info);
            if (err != MZ_OK)
                break;

            err = mz_zip_reader_entry_open(reader);
            if (err != MZ_OK)
                break;

            /* Return value isn't checked here because we can't predict what
               the value will be. */
            mz_zip_reader_entry_is_dir(reader);
            mz_zip_reader_entry_get_first_hash(reader, &hash_algorithm, &hash_digest_size);
            if (hash_digest_size > 0 && hash_digest_size <= MZ_HASH_MAX_SIZE)
                mz_zip_reader_entry_get_hash(reader, hash_algorithm, hash_digest,
                    hash_digest_size);

            err = mz_zip_reader_entry_read(reader, buffer, sizeof(buffer));
            if (err < 0)
                break;

            err = mz_zip_reader_entry_close(reader);
            if (err != MZ_OK)
                break;

            err = mz_zip_reader_goto_next_entry(reader);
        }

        mz_zip_reader_entry_close(reader);

        /* Return value isn't checked here because we can't predict what the value
           will be. */
        mz_zip_reader_locate_entry(reader, MZ_FUZZ_TEST_FILENAME, 0);
        mz_zip_reader_locate_entry(reader, MZ_FUZZ_TEST_FILENAMEUC, 1);

        mz_zip_reader_close(reader);
    }

    mz_zip_reader_delete(&reader);

    return 0;
}

/***************************************************************************/

#ifdef __cplusplus
}
#endif

