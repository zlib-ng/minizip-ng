/* zip_rw_reader_fuzzer.c - Fuzzer for the minizip-ng high level zip reader API.
   part of the minizip-ng project

   Copyright (C) 2026 Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

/* Fuzzes the high-level reader API in mz_zip_rw.c. No existing fuzz target
   reaches this code: the fuzz binaries contain no mz_zip_rw.o at all because
   nothing references it and static archives drop unreferenced objects.

   Threat model: the whole archive buffer is untrusted, exactly like an
   application calling mz_zip_reader_open_buffer() on a downloaded zip.
   The attacker controls names, extra fields, comments, encryption flags,
   compression methods and all offsets/sizes in the archive.

   Exercised here:
     - archive open, central directory parsing, recovery mode
     - entry enumeration, info, hash extra fields, directories
     - bounded entry decompression (8 MiB cap), including pkcrypt/wzaes
       entries via a fixed password when encryption support is compiled in
       (left unset in no-encryption builds so stored entries still open)
     - entry_save_buffer with its documented allocation contract
       (buffer of file_info->uncompressed_size, capped at 64 KiB)
     - locate_entry case-sensitive and case-insensitive lookups
     - unzip_cd (zipped central directory, unwrapped before enumeration so
       the counted and the extracted entry sets match)
     - save_all extraction into a private per-process directory: entry-name
       resolution, directory creation, symlink/traversal defenses
       (mz_path_combine_safe, mz_dir_has_unsafe_symlink) and the posix file
       stream layers
     - extraction gated on a complete enumeration within the read cap
       (save_all itself has no byte budget)
     - extraction directory cleanup between iterations via nftw with
       FTW_PHYS: bounded in stack and descriptors, attacker-controlled
       symlinks are removed, never followed */

#ifndef _GNU_SOURCE
#  define _GNU_SOURCE /* nftw, mkdtemp */
#endif

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mz.h"
#include "mz_strm.h"
#include "mz_strm_mem.h"
#include "mz_os.h"
#include "mz_zip.h"
#include "mz_zip_rw.h"

#ifdef __cplusplus
extern "C" {
#endif

/***************************************************************************/

#define MZ_FUZZ_TEST_PWD  "test123"
#define MZ_FUZZ_TEST_NAME "foo"
#define MZ_FUZZ_TEST_NAMEUC "FOO"
#define MZ_FUZZ_DEST_DIR_TEMPLATE "/tmp/mz_rw_reader_fzXXXXXX"
#define MZ_FUZZ_READ_CAP  (8ll * 1024ll * 1024ll)
#define MZ_FUZZ_SAVE_CAP  (64 * 1024)
#define MZ_FUZZ_CDCD_NAME "__cdcd__"

/***************************************************************************/

static int mz_fuzz_remove_tree_cb(const char *path, const struct stat *sb,
        int typeflag, struct FTW *ftwbuf) {
    MZ_UNUSED(sb);
    MZ_UNUSED(typeflag);
    MZ_UNUSED(ftwbuf);
    remove(path);
    return 0;
}

static void mz_fuzz_remove_tree(const char *path) {
    /* nftw walks the tree iteratively with a bounded descriptor budget, so
       a deep extraction tree can neither exhaust the descriptor limit
       (RLIMIT_NOFILE) nor overflow the stack during cleanup.  FTW_PHYS
       never follows symlinks, so attacker-controlled symlinks are removed
       themselves, never traversed; FTW_DEPTH removes children before
       parents so directories can be unlinked. */
    nftw(path, mz_fuzz_remove_tree_cb, 16, FTW_DEPTH | FTW_PHYS);
}

/* Preflight: mz_zip_reader_open automatically unwraps a __cdcd__ first entry
   (mz_zip_reader_unzip_cd) with no size bound, so a declared-size
   central-directory bomb would allocate beyond the read cap inside
   mz_zip_reader_open_buffer, before the guard on the explicit unwrap below
   can run.  Parse the central directory once with the low-level zip API and
   reject archives whose outer __cdcd__ entry declares more than the cap.
   Ordinary archives and wrapped directories within the cap are unaffected;
   recovery mirrors the reader's slice so the preflight parses exactly what
   the reader would parse.  Parse failures return 0: without a parsed
   central directory the auto-unwrap cannot find a __cdcd__ entry either. */
static int mz_fuzz_outer_cdcd_over_cap(const uint8_t *data, size_t size, uint8_t recover) {
    void *stream = NULL;
    void *zip = NULL;
    mz_zip_file *file_info = NULL;
    int over_cap = 0;

    stream = mz_stream_mem_create();
    if (!stream)
        return 0;
    mz_stream_mem_open(stream, NULL, MZ_OPEN_MODE_READ);
    mz_stream_mem_set_buffer(stream, (void *)data, (int32_t)size);

    zip = mz_zip_create();
    if (!zip) {
        mz_stream_mem_delete(&stream);
        return 0;
    }
    mz_zip_set_recover(zip, recover);

    if (mz_zip_open(zip, stream, MZ_OPEN_MODE_READ) == MZ_OK) {
        /* The reader's auto-unwrap only fires on a __cdcd__ first entry. */
        if (mz_zip_goto_first_entry(zip) == MZ_OK &&
            mz_zip_entry_get_info(zip, &file_info) == MZ_OK &&
            strcmp(file_info->filename, MZ_FUZZ_CDCD_NAME) == 0 &&
            file_info->uncompressed_size > MZ_FUZZ_READ_CAP)
            over_cap = 1;
        mz_zip_close(zip);
    }

    mz_zip_delete(&zip);
    mz_stream_mem_delete(&stream);
    return over_cap;
}

/***************************************************************************/

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    void *reader = NULL;
    mz_zip_file *file_info = NULL;
    uint8_t *save_buf = NULL;
    char chunk[1024];
    char dest_dir[] = MZ_FUZZ_DEST_DIR_TEMPLATE;
    const char *archive_comment = NULL;
    uint16_t hash_algorithm = 0;
    uint16_t hash_digest_size = 0;
    uint8_t hash_digest[MZ_HASH_MAX_SIZE];
    uint8_t zip_cd = 0;
    uint8_t raw = 0;
    uint8_t recover = 0;
    int32_t err = MZ_OK;
    int64_t total_read = 0;
    int32_t read_len = 0;
    int32_t save_len = 0;

    if (size < 4)
        return 0;

    reader = mz_zip_reader_create();
    if (!reader)
        return 1;

    /* Mirror unzip_fuzzer: recovery enabled on a slice of the corpus. */
    recover = (size & 0xE0) == 0xE0;
    mz_zip_reader_set_recover(reader, recover);
#if defined(HAVE_PKCRYPT) || defined(HAVE_WZAES)
    /* Fixed password so pkcrypt/wzaes entries also decrypt. */
    mz_zip_reader_set_password(reader, MZ_FUZZ_TEST_PWD);
#else
    /* No encryption support: the library is built with MZ_ZIP_NO_ENCRYPTION,
       where mz_zip_entry_read_open rejects any non-NULL password with
       MZ_SUPPORT_ERROR even for stored entries, so a fixed password would
       end enumeration before entry reads, buffer saves and extraction get
       any coverage.  unzip_fuzzer leaves the password unset for the same
       reason. */
#endif

    /* Skip before open: mz_zip_reader_open unwraps a __cdcd__ first entry
       internally with no size bound, so an over-cap outer entry must be
       rejected before it (see the preflight above). */
    if (mz_fuzz_outer_cdcd_over_cap(data, size, recover)) {
        mz_zip_reader_delete(&reader);
        return 0;
    }

    if (mz_zip_reader_open_buffer(reader, (uint8_t *)data, (int32_t)size, 0) == MZ_OK) {
        mz_zip_reader_get_comment(reader, &archive_comment);
        mz_zip_reader_get_zip_cd(reader, &zip_cd);
        mz_zip_reader_get_raw(reader, &raw);

        /* Unwrap a nested central directory before enumerating: the unwrap
           replaces the active entry set, so the counted entries and the
           extracted entries are the same.  unzip_cd copies the whole
           __cdcd__ entry into memory, so skip the unwrap when its declared
           size exceeds the read cap and a compressible central-directory
           bomb cannot turn into an out-of-memory report.  The preflight
           above already rejected over-cap outer entries before the reader's
           internal unwrap; this guard keeps the explicit unwrap bounded on
           its own terms.  Archives without a __cdcd__ first entry are
           unchanged. */
        if (mz_zip_reader_goto_first_entry(reader) == MZ_OK &&
            mz_zip_reader_entry_get_info(reader, &file_info) == MZ_OK &&
            file_info->uncompressed_size <= MZ_FUZZ_READ_CAP) {
            mz_zip_reader_unzip_cd(reader);
        }

        err = mz_zip_reader_goto_first_entry(reader);
        while (err == MZ_OK) {
            err = mz_zip_reader_entry_get_info(reader, &file_info);
            if (err != MZ_OK)
                break;

            mz_zip_reader_entry_is_dir(reader);

            err = mz_zip_reader_entry_open(reader);
            if (err != MZ_OK)
                break;

            mz_zip_reader_entry_get_first_hash(reader, &hash_algorithm, &hash_digest_size);
            if (hash_digest_size > 0 && hash_digest_size <= MZ_HASH_MAX_SIZE)
                mz_zip_reader_entry_get_hash(reader, hash_algorithm, hash_digest,
                    hash_digest_size);

            /* Bounded decompression: stop after the cap so a decompression
               bomb cannot dominate the run (fuzzer hygiene, not a product
               guarantee). */
            while ((read_len = mz_zip_reader_entry_read(reader, chunk, sizeof(chunk))) > 0) {
                total_read += read_len;
                if (total_read > MZ_FUZZ_READ_CAP)
                    break;
            }
            mz_zip_reader_entry_close(reader);
            if (total_read > MZ_FUZZ_READ_CAP)
                break;

            /* Allocation contract of entry_save_buffer: exactly the
               uncompressed size reported for the entry. */
            save_len = mz_zip_reader_entry_save_buffer_length(reader);
            if (save_len > 0 && save_len <= MZ_FUZZ_SAVE_CAP) {
                save_buf = malloc(save_len);
                if (save_buf) {
                    mz_zip_reader_entry_save_buffer(reader, save_buf, save_len);
                    free(save_buf);
                    save_buf = NULL;
                }
            }

            err = mz_zip_reader_goto_next_entry(reader);
        }

        mz_zip_reader_locate_entry(reader, MZ_FUZZ_TEST_NAME, 0);
        mz_zip_reader_locate_entry(reader, MZ_FUZZ_TEST_NAMEUC, 1);

        /* Extract only when every entry was enumerated and read within the
           cap: save_all itself has no byte budget, so extracting a partially
           read or over-cap archive would not be bounded.  The directory is
           private to this process, so parallel fuzzer processes cannot share
           or delete each other's extraction output. */
        if (err == MZ_END_OF_LIST && total_read <= MZ_FUZZ_READ_CAP) {
            if (mkdtemp(dest_dir) != NULL) {
                mz_zip_reader_save_all(reader, dest_dir);
                mz_fuzz_remove_tree(dest_dir);
            }
        }

        mz_zip_reader_close(reader);
    }

    mz_zip_reader_delete(&reader);

    return 0;
}

/***************************************************************************/

#ifdef __cplusplus
}
#endif

