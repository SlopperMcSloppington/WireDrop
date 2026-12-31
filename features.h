// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "core.h"
#include <iostream>
#include <csignal>
#ifndef _WIN32
#include <termios.h>
#endif
string spaceText(const string &path) {
  error_code ec;
  if (path.empty())
    return "Select a destination folder";
  auto sp = fs::space(fs::u8path(path), ec);
  if (ec)
    return "Free space unavailable";
  ostringstream out;
  out << fixed << setprecision(2) << double(sp.available) / 1073741824
      << " GiB free";
  return out.str();
}
unsigned optionValue(string value, unsigned minValue, unsigned maxValue) {
  check(!value.empty() && value.size() <= 8 &&
            value.find_first_not_of("0123456789") == string::npos,
        "Enter whole numbers for speed and expiry");
  auto n = stoul(value);
  check(n == 0 || (n >= minValue && n <= maxValue),
        "Limit: 0 or 16-1048576 KiB/s. Expiry: 0-10080 minutes.");
  return n;
}
void hashFile(Job &j, string path, string expected) {
  try {
    Chain parents;
    Pinned file;
    file.open(parents.lock(fs::u8path(path), false));
    check(!file.dir, "Select one regular file");
    for (char &c : expected)
      c = tolower((unsigned char)c);
    check(expected.empty() ||
              (expected.size() == 64 &&
               expected.find_first_not_of("0123456789abcdef") == string::npos),
          "Expected SHA-256 must be 64 hex characters");
    j.total = file.size;
    j.say("Calculating SHA-256...");
    vector<unsigned char> block(262144);
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    struct Cleanup {
      mbedtls_sha256_context *c;
      ~Cleanup() { mbedtls_sha256_free(c); }
    } cleanup{&ctx};
    check(!mbedtls_sha256_starts(&ctx, 0));
    while (j.count < j.total) {
      j.poll();
      size_t n = min<U>(block.size(), j.total - j.count);
      file.readBlock(block.data(), n);
      check(!mbedtls_sha256_update(&ctx, block.data(), n));
      j.count += n;
    }
    unsigned char result[32];
    check(!mbedtls_sha256_finish(&ctx, result));
    check(file.unchanged(), "File changed during verification. Please retry.");
    ostringstream out;
    for (auto c : result)
      out << hex << setw(2) << setfill('0') << int(c);
    j.digest = out.str();
    j.files = 1;
    j.success = expected.empty() || expected == j.digest;
    j.say(expected.empty() ? "SHA-256 calculated"
          : j.success      ? "SHA-256 matches"
                           : "SHA-256 mismatch");
  } catch (const exception &e) {
    j.say(e.what());
  }
  j.finish();
}
