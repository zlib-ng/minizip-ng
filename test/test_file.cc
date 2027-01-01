/* test_file.cc - Test file functionality
   part of the minizip-ng project

   Copyright (C) Nathan Moinvaziri
     https://github.com/zlib-ng/minizip-ng

   This program is distributed under the terms of the same license as zlib.
   See the accompanying LICENSE file for the full text of the license.
*/

#include "mz.h"
#include "mz_os.h"
#include "mz_zip.h"

#include <gtest/gtest.h>
#include <fstream>
#include <cstdio>

#if GTEST_OS_WINDOWS
TEST(os, get_file_date_ads) {
    const std::string main_stream_name = "minizip_ads_test";
    const std::string ads_name = main_stream_name + ":ads";
    const std::string ads_contents = "Alternate Data Stream";

    // Create main stream
    std::ofstream main_stream(main_stream_name);
    main_stream.close();

    // Attach ADS
    std::ofstream ads(ads_name);
    ads << ads_contents;
    ads.close();

    // Get file date
    time_t modified_date = 0;
    time_t accessed_date = 0;
    time_t creation_date = 0;

    EXPECT_EQ(MZ_OK, mz_os_get_file_date(ads_name.c_str(), &modified_date, &accessed_date, &creation_date));

    std::remove(main_stream_name.c_str());

    ASSERT_GT(modified_date, 0);
    ASSERT_GT(accessed_date, 0);
    ASSERT_GT(creation_date, 0);
}
#endif

TEST(zip, ntfs_time_conversion) {
    time_t unix_time = 0;
    uint64_t ntfs_time = 0;

    /* NTFS times before the Unix epoch must not wrap to the far future.
       1601 is only representable when time_t is wider than 32 bits. */
    if (sizeof(time_t) > 4) {
        EXPECT_EQ(MZ_OK, mz_zip_ntfs_to_unix_time(0, &unix_time));
        EXPECT_EQ(-11644473600LL, (long long)unix_time);
    } else {
        EXPECT_EQ(MZ_FORMAT_ERROR, mz_zip_ntfs_to_unix_time(0, &unix_time));
    }
    EXPECT_EQ(MZ_OK, mz_zip_ntfs_to_unix_time(116444736000000000ULL - 10000000ULL, &unix_time));
    EXPECT_EQ(-1, (long long)unix_time);
    EXPECT_EQ(MZ_OK, mz_zip_ntfs_to_unix_time(116444736000000000ULL, &unix_time));
    EXPECT_EQ(0, (long long)unix_time);

    if (sizeof(time_t) > 4) {
        EXPECT_EQ(MZ_OK, mz_zip_unix_to_ntfs_time((time_t)-11644473600LL, &ntfs_time));
        EXPECT_EQ(0ULL, (unsigned long long)ntfs_time);
        /* Out of range values are rejected instead of wrapping. */
        EXPECT_EQ(MZ_PARAM_ERROR, mz_zip_unix_to_ntfs_time((time_t)-11644473601LL, &ntfs_time));
        EXPECT_EQ(MZ_PARAM_ERROR, mz_zip_unix_to_ntfs_time((time_t)2000000000000LL, &ntfs_time));
    }
    EXPECT_EQ(MZ_OK, mz_zip_unix_to_ntfs_time(-1, &ntfs_time));
    EXPECT_EQ(116444736000000000ULL - 10000000ULL, (unsigned long long)ntfs_time);
    EXPECT_EQ(MZ_OK, mz_zip_unix_to_ntfs_time(0, &ntfs_time));
    EXPECT_EQ(116444736000000000ULL, (unsigned long long)ntfs_time);
}
