// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <map>
#ifdef _WIN32
#include <sddl.h>
#include <winternl.h>
#else
#include <sys/stat.h>
#include <sys/statvfs.h>
#endif
constexpr U maxEntries = 512;
struct Pinned {
  fs::path location;
  bool dir = false;
  U size = 0;
#ifdef _WIN32
  HANDLE h = INVALID_HANDLE_VALUE;
  BY_HANDLE_FILE_INFORMATION st{};
  ~Pinned() {
    if (h != INVALID_HANDLE_VALUE)
      CloseHandle(h);
  }
  void open(fs::path p, bool ancestor = false) {
    location = p;
    // Hold the entire chain without write/delete sharing, including reparse
    // points.
    h = CreateFileW(p.c_str(), ancestor ? FILE_READ_ATTRIBUTES : GENERIC_READ,
                    FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    nullptr);
    if (h == INVALID_HANDLE_VALUE &&
        GetLastError() == ERROR_TOO_MANY_OPEN_FILES)
      throw runtime_error("Too many open files. Select fewer items.");
    check(h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_DISK &&
              GetFileInformationByHandle(h, &st) &&
              !(st.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
          "Cannot lock path. Links and busy files are unsupported.");
    dir = st.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
    size = (U(st.nFileSizeHigh) << 32) | st.nFileSizeLow;
  }
  bool unchanged() const {
    BY_HANDLE_FILE_INFORMATION now{};
    return GetFileInformationByHandle(h, &now) &&
           now.nFileSizeHigh == st.nFileSizeHigh &&
           now.nFileSizeLow == st.nFileSizeLow &&
           CompareFileTime(&now.ftLastWriteTime, &st.ftLastWriteTime) == 0;
  }
  void readBlock(unsigned char *b, size_t n) {
    DWORD got = 0;
    check(ReadFile(h, b, DWORD(n), &got, nullptr) && got == n,
          "Source read failed");
  }
#else
  int h = -1;
  ~Pinned() {
    if (h >= 0)
      ::close(h);
  }
  struct stat st{};
  static void checkLimit(int fd) {
    if (fd < 0 && (errno == EMFILE || errno == ENFILE))
      throw runtime_error("Too many open files. Select fewer items.");
  }
  void open(fs::path p, bool ancestor = false) {
    h = ::open(p.c_str(), O_PATH | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC |
                              O_NOCTTY | (ancestor ? O_DIRECTORY : 0));
    checkLimit(h);
    check(h >= 0 && !fstat(h, &st) &&
              (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)),
          "Cannot open path. Links and special files are unsupported.");
    dir = S_ISDIR(st.st_mode);
    size = st.st_size;
    location = fs::path("/proc/self/fd") / to_string(h);
    if (!dir) {
      int readable = ::open(location.c_str(), O_RDONLY | O_CLOEXEC);
      checkLimit(readable);
      check(readable >= 0, "Cannot read selected file");
      ::close(h);
      h = readable;
    }
  }
  bool unchanged() const {
    struct stat now{};
    return !fstat(h, &now) && now.st_dev == st.st_dev &&
           now.st_ino == st.st_ino && now.st_size == st.st_size &&
           now.st_mtim.tv_sec == st.st_mtim.tv_sec &&
           now.st_mtim.tv_nsec == st.st_mtim.tv_nsec &&
           now.st_ctim.tv_sec == st.st_ctim.tv_sec &&
           now.st_ctim.tv_nsec == st.st_ctim.tv_nsec;
  }
  void readBlock(unsigned char *b, size_t n) {
    while (n) {
      auto k = ::read(h, b, n);
      if (k < 0 && errno == EINTR)
        continue;
      check(k > 0, "Source read failed");
      b += k;
      n -= k;
    }
  }
#endif
  Pinned() = default;
  Pinned(const Pinned &) = delete;
};
struct Chain {
  // Each cache lives only as long as its snapshot. On Linux, x is relative
  // to a still-pinned parent via /proc/self/fd. Never resolve symlinks.
  map<fs::path, unique_ptr<Pinned>> pins;
  Pinned *leaf = nullptr;
  fs::path lock(fs::path path, bool destination) {
    auto p = fs::absolute(path).lexically_normal();
    if (p != p.root_path() && p.filename().empty())
      p = p.parent_path();
    check(destination || !p.filename().empty(),
          "Select a file or folder below the drive root");
    auto here = p.root_path();
#ifdef _WIN32
    check(here.native().size() == 3 &&
              GetDriveTypeW(here.c_str()) == DRIVE_FIXED,
          "Select a fixed local drive");
#endif
#ifdef _WIN32
    DWORD flags = 0;
    check(GetVolumeInformationW(here.c_str(), nullptr, 0, nullptr, nullptr,
                                &flags, nullptr, 0) &&
              (flags & FILE_PERSISTENT_ACLS),
          "Select a drive supporting file permissions");
#endif
    auto append = [&](const fs::path &x) {
      auto it = pins.find(x);
      if (it == pins.end()) {
        auto pin = make_unique<Pinned>();
        pin->open(x, true);
        check(pin->dir, "Expected a folder");
        it = pins.emplace(x, move(pin)).first;
      }
      leaf = it->second.get();
      here = leaf->location;
    };
    append(here);
    auto parent = destination ? p : p.parent_path();
    for (auto &part : parent.relative_path()) {
      if (part.empty())
        continue;
#ifdef _WIN32
      safeName(part.u8string());
#endif
      append(here / part);
    }
#ifndef _WIN32
    if (destination) {
      auto &st = leaf->st;
      check(st.st_uid == geteuid() && !(st.st_mode & 0022),
            "Choose a folder you own without group or public write access.");
    }
#endif
    return destination ? here : here / p.filename();
  }
};
struct Source {
  Pinned file;
  string name;
  vector<unique_ptr<Source>> children;
  void load(Job &j, fs::path p, U &count, int depth = 0) {
    j.poll();
    check(depth <= 64 && ++count <= maxEntries,
          "Limit of 512 entries or 64 levels exceeded");
    name = p.filename().u8string();
    safeName(name);
    file.open(p);
    if (file.dir) {
      for (auto &e : fs::directory_iterator(file.location)) {
        children.emplace_back(make_unique<Source>());
        children.back()->load(j, e.path(), count, depth + 1);
      }
    } else {
      check(file.size <= INT64_MAX - j.total);
      j.total += file.size;
    }
  }
};
struct Snapshot {
  void loadMany(Job &j, fs::path first) {
    if (j.paths.size() < 2) {
      load(j, first);
      return;
    }
    check(j.paths.size() < maxEntries, "Too many files");
    root.name = "WireDrop-" + generateCode().substr(0, 10);
    root.file.dir = true;
    count = 1;
    set<string> names;
    for (auto &item : j.paths) {
      auto path = parents.lock(fs::u8path(item), false);
      string name = path.filename().u8string();
      for (char &c : name)
        c = tolower((unsigned char)c);
      check(names.insert(name).second, "Two selected items have the same name");
      root.children.emplace_back(make_unique<Source>());
      root.children.back()->load(j, path, count, 1);
    }
  }
  Chain parents;
  Source root;
  U count = 0;
  void load(Job &j, fs::path p) { root.load(j, parents.lock(p, false), count); }
};
struct Stage {
  fs::path path;
#ifdef _WIN32
  Pinned guard;
#endif
  void create(fs::path p, [[maybe_unused]] Chain &parent) {
#ifdef _WIN32
    PSECURITY_DESCRIPTOR sd = nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)", SDDL_REVISION_1, &sd, nullptr));
    // Atomically create and pin the private folder relative to the open parent.
    auto name = p.filename().wstring();
    UNICODE_STRING relative{};
    relative.Buffer = name.data();
    relative.Length = relative.MaximumLength =
        USHORT(name.size() * sizeof(wchar_t));
    OBJECT_ATTRIBUTES attr{};
    InitializeObjectAttributes(&attr, &relative, OBJ_CASE_INSENSITIVE,
                               parent.leaf->h, sd);
    IO_STATUS_BLOCK io{};
    HANDLE h = nullptr;
    auto rc = NtCreateFile(
        &h, FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE, &attr, &io, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_CREATE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    LocalFree(sd);
    check(rc == 0 && h, "Cannot create a locked staging folder");
    guard.h = h;
#else
    check(!mkdir(p.c_str(), 0700), "Cannot create private staging directory");
#endif
    path = p;
  }
  ~Stage() {
#ifdef _WIN32
    if (guard.h != INVALID_HANDLE_VALUE) {
      // Do not resolve this name again after unlocking.
      try {
        for (auto &e : fs::directory_iterator(path)) {
          error_code ec;
          fs::remove_all(e.path(), ec);
        }
      } catch (...) {
      }
      FILE_DISPOSITION_INFO disposition{TRUE};
      SetFileInformationByHandle(guard.h, FileDispositionInfo, &disposition,
                                 sizeof disposition);
      return;
    }
#endif
    if (!path.empty()) {
      error_code ec;
      fs::remove_all(path, ec);
    }
  }
};
