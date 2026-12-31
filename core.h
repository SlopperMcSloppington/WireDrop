// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#ifdef _WIN32
#define NOMINMAX
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <unistd.h>
using SOCKET = int;
#define closesocket close
#define INVALID_SOCKET (-1)
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/platform_util.h>
#include <memory>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <mutex>
#include <thread>
#include <vector>
using namespace std;
namespace fs = std::filesystem;
using U = uint64_t;
using Clock = chrono::steady_clock;
void check(bool ok, const char *why = "Connection lost or transfer failed") {
  if (!ok)
    throw runtime_error(why);
}
bool localIP(unsigned a) {
  return a >> 24 == 10 || a >> 20 == 0xac1 || a >> 16 == 0xc0a8;
}
struct Net {
  unsigned ip, mask;
  bool valid(unsigned x) const {
    return localIP(x) && mask && (~mask & (~mask + 1)) == 0 && (x & ~mask) &&
           ((x & ~mask) != ~mask);
  }
  bool allows(unsigned x) const {
    return valid(ip) && valid(x) && !((ip ^ x) & mask);
  }
  string label() const {
    char s[32];
    in_addr a{};
    a.s_addr = htonl(ip);
    return inet_ntop(AF_INET, &a, s, sizeof s);
  }
};
vector<Net> networks() {
  vector<Net> v;
  auto add = [&](unsigned a, unsigned m) {
    Net n{ntohl(a), ntohl(m)};
    if (n.valid(n.ip))
      v.push_back(n);
  };
#ifdef _WIN32
  ULONG size = 16000;
  vector<char> b(size);
  for (int i = 0; i < 3; i++) {
    auto p = (IP_ADAPTER_ADDRESSES *)b.data();
    auto r = GetAdaptersAddresses(AF_INET, 0, nullptr, p, &size);
    if (r == ERROR_BUFFER_OVERFLOW) {
      b.resize(size);
      continue;
    }
    if (!r)
      for (; p; p = p->Next)
        if (p->OperStatus == IfOperStatusUp &&
            (p->IfType == 6 || p->IfType == 71))
          for (auto q = p->FirstUnicastAddress; q; q = q->Next) {
            int bits = q->OnLinkPrefixLength;
            if (bits > 0 && bits <= 30)
              add(((sockaddr_in *)q->Address.lpSockaddr)->sin_addr.s_addr,
                  htonl(~0u << (32 - bits)));
          }
    break;
  }
#else
  ifaddrs *h = nullptr;
  if (!getifaddrs(&h)) {
    for (auto p = h; p; p = p->ifa_next)
      if (p->ifa_addr && p->ifa_netmask && p->ifa_addr->sa_family == AF_INET &&
          (p->ifa_flags & IFF_UP) &&
          !(p->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)))
        add(((sockaddr_in *)p->ifa_addr)->sin_addr.s_addr,
            ((sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr);
    freeifaddrs(h);
  }
#endif
  return v;
}
struct Sock {
  SOCKET fd;
  explicit Sock(SOCKET s) : fd(s) {
    check(fd != INVALID_SOCKET, "Cannot open socket");
  }
  Sock(const Sock &) = delete;
  ~Sock() { closesocket(fd); }
  void setup() {
    int ttl = 1;
    check(!setsockopt(fd, IPPROTO_IP, IP_TTL, (char *)&ttl, sizeof ttl));
#ifdef _WIN32
    u_long x = 1;
    check(!ioctlsocket(fd, FIONBIO, &x));
#else
    int x = 1;
    check(!ioctl(fd, FIONBIO, &x));
#endif
  }
};
bool again() {
#ifdef _WIN32
  return WSAGetLastError() == WSAEWOULDBLOCK;
#else
  return errno == EAGAIN || errno == EINTR || errno == EINPROGRESS;
#endif
}
struct Job {
  bool verifyDisk = true;
  atomic<bool> verifying{false};
  atomic<U> verified{0};
  atomic<bool> stop{false}, done{false};
  atomic<U> total{0}, count{0};
  mutex guard;
  string status = "Ready";
  void say(string s) {
    lock_guard<mutex> l(guard);
    status = s;
  }
  string readStatus() {
    lock_guard<mutex> l(guard);
    return status;
  }
  void poll() { check(!stop, "Cancelled"); }
  void waitIO(SOCKET fd, bool output, bool forever = false,
              Clock::time_point until = Clock::time_point::max()) {
    for (int i = 0; forever || i < 300; i++) {
      poll();
      check(Clock::now() < until, "Connection timed out");
#ifndef _WIN32
      check(fd >= 0 && fd < FD_SETSIZE, "Too many open files");
#endif
      fd_set a;
      FD_ZERO(&a);
      FD_SET(fd, &a);
      timeval t{0, 100000};
      int r = select(int(fd + 1), output ? nullptr : &a, output ? &a : nullptr,
                     nullptr, &t);
      check(r >= 0);
      if (r)
        return;
    }
    throw runtime_error("Timed out. Check the IP and firewall.");
  }
};
string generateCode() {
  unsigned char raw[16];
  mbedtls_entropy_context e;
  mbedtls_entropy_init(&e);
  int rc = mbedtls_entropy_func(&e, raw, sizeof raw);
  mbedtls_entropy_free(&e);
  check(!rc, "Random generator failed");
  string result;
  for (auto c : raw) {
    const char *d = "0123456789abcdef";
    result += d[c >> 4];
    result += d[c & 15];
  }
  mbedtls_platform_zeroize(raw, sizeof raw);
  return result;
}
bool validCode(const string &s) {
  return s.size() == 32 &&
         s.find_first_not_of("0123456789abcdef") == string::npos;
}
struct TLS {
  Clock::time_point deadline = Clock::time_point::max();
  bool authenticated = false;
  void within() {
    j.poll();
    check(Clock::now() < deadline, "Connection timed out");
  }

  Job &j;
  SOCKET fd;
  bool sender;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context rng;
  TLS(Job &job, SOCKET f, bool s) : j(job), fd(f), sender(s) {
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&rng);
  }
  ~TLS() {
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&entropy);
  }
  static int out(void *p, const unsigned char *b, size_t n) {
    int r = send(((TLS *)p)->fd, (const char *)b, int(n), 0);
    return r < 0 && again() ? MBEDTLS_ERR_SSL_WANT_WRITE : r;
  }
  static int in(void *p, unsigned char *b, size_t n) {
    int r = recv(((TLS *)p)->fd, (char *)b, int(n), 0);
    return r < 0 && again() ? MBEDTLS_ERR_SSL_WANT_READ : r;
  }
  int retry(int r, const char *msg) {
    j.poll();
    if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
      within();
      j.waitIO(fd, r == MBEDTLS_ERR_SSL_WANT_WRITE, false, deadline);
      return -1;
    }
    check(r >= 0, msg);
    return r;
  }
  void start(const string &pw) {
    check(validCode(pw), "Enter the generated 32-character key");
    deadline = Clock::now() + chrono::seconds(8);
    j.say("Checking key...");
    check(!mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy, nullptr,
                                 0),
          "Random source failed");
    check(!mbedtls_ssl_config_defaults(
        &conf, sender ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT));
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &rng);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    static const int suites[] = {
        MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, 0};
    mbedtls_ssl_conf_ciphersuites(&conf, suites);
    const unsigned char id[] = "WireDrop-v1.0.2";
    check(!mbedtls_ssl_conf_psk(&conf, (const unsigned char *)pw.data(),
                                pw.size(), id, sizeof id - 1));
    check(!mbedtls_ssl_setup(&ssl, &conf));
    mbedtls_ssl_set_bio(&ssl, this, out, in, nullptr);
    while (retry(mbedtls_ssl_handshake(&ssl),
                 "Authentication failed. Check the share key.") < 0) {
    }
    within();
    authenticated = true;
  }
  void io(void *ptr, size_t n, bool forward = true) {
    deadline = Clock::now() + chrono::seconds(30);
    auto b = (unsigned char *)ptr;
    while (n) {
      j.poll();
      within();
      size_t k = min<size_t>(16384, n);
      int r = retry(sender == forward ? mbedtls_ssl_write(&ssl, b, k)
                                      : mbedtls_ssl_read(&ssl, b, k),
                    "Secure connection interrupted");
      if (r < 0)
        continue;
      check(r > 0);
      b += r;
      n -= r;
    }
  }
  U number(U x) {
    unsigned char b[8];
    for (int i = 0; i < 8; i++)
      b[i] = x >> (8 * i);
    io(b, 8);
    x = 0;
    for (int i = 7; i >= 0; i--)
      x = x * 256 + b[i];
    return x;
  }
  // Only the final acknowledgement can be preceded by read-back progress.
  void waitForSave() {
    U last = 0;
    for (;;) {
      unsigned char kind = 0;
      io(&kind, 1, false);
      if (kind == 1)
        return;
      check(kind == 2, "Invalid verification response");
      unsigned char bytes[8];
      io(bytes, sizeof bytes, false);
      U progress = 0;
      for (int i = 7; i >= 0; --i)
        progress = (progress << 8) | bytes[i];
      check(progress > last && progress <= j.total, "Invalid verification progress");
      last = progress;
      j.verified = progress;
      j.verifying = true;
      j.say("Receiver is verifying saved files...");
    }
  }
  void reportProgress(U progress) {
    unsigned char msg[9] = {2};
    for (int i = 0; i < 8; ++i)
      msg[i+1] = static_cast<unsigned char>(progress >> (8*i));
    io(msg, sizeof msg, false);
  }
  void ack() {
    char c = sender ? 0 : 1;
    io(&c, 1, false);
    check(c == 1);
  }
};
void safeName(string s) {
  const char *err = "Unsupported filename";
  check(!s.empty() && s.size() <= 255 && s.back() != '.' && s.back() != ' ',
        err);
  for (unsigned char c : s)
    check(c >= 32 && string("/\\:*?\"<>|").find(c) == string::npos, err);
  string stem = s.substr(0, s.find('.'));
  while (!stem.empty() && stem.back() == ' ')
    stem.pop_back();
  for (char &c : stem)
    c = toupper((unsigned char)c);
  check(stem != "CON" && stem != "PRN" && stem != "AUX" && stem != "NUL" &&
            stem != "CONIN$" && stem != "CONOUT$" &&
            !((stem.rfind("COM", 0) == 0 || stem.rfind("LPT", 0) == 0) &&
              ((stem.size() == 4 && isdigit((unsigned char)stem[3])) ||
               stem.substr(3) == "¹" || stem.substr(3) == "²" ||
               stem.substr(3) == "³")),
        err);
}
#include "storage.h"
struct Transfer : TLS {
  using TLS::TLS;
  vector<unsigned char> buf = vector<unsigned char>(262144);
  U entries = 0;
  struct Pending {
    fs::path path;
    U size;
    array<unsigned char,32> digest;
  };
  vector<Pending> pending;

  void verifySaved(Clock::time_point last) {
    j.say("Checking saved files against sender SHA-256...");
    j.verifying = true;
    U checked = 0;
    for (const auto &item : pending) {
      j.poll();
      Pinned file;
      file.open(item.path);
      check(!file.dir && file.size == item.size, "Integrity failed: saved file size changed");
      mbedtls_sha256_context ctx;
      mbedtls_sha256_init(&ctx);
      struct Release {
        mbedtls_sha256_context *ctx;
        ~Release() { mbedtls_sha256_free(ctx); }
      } release{&ctx};
      check(!mbedtls_sha256_starts(&ctx, 0));
      for (U left = item.size; left;) {
        j.poll();
        size_t k = min<U>(left, buf.size());
        file.readBlock(buf.data(), k);
        check(!mbedtls_sha256_update(&ctx, buf.data(), k));
        left -= k;
        checked += k;
        j.verified = checked;
        if (Clock::now() - last >= chrono::seconds(4)) {
          reportProgress(checked);
          last = Clock::now();
        }
      }
      array<unsigned char,32> actual{};
      check(!mbedtls_sha256_finish(&ctx, actual.data()));
      check(actual == item.digest, "Integrity failed: saved file SHA-256 mismatch");
    }
    check(checked == j.total, "Incomplete read-back");
    j.poll();
  }
  void stream(fs::path p, U n, Pinned *src = nullptr) {
    check(n <= j.total - j.count, "Source size changed");
    const U size = n;
    ofstream f;
    if (!sender) {
      f.open(p, ios::binary | ios::out);
      check(bool(f), "Cannot create file");
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    struct Cleanup {
      mbedtls_sha256_context *c;
      ~Cleanup() { mbedtls_sha256_free(c); }
    } cleanup{&ctx};
    check(!mbedtls_sha256_starts(&ctx, 0));
    while (n) {
      size_t k = min<U>(n, buf.size());
      if (sender)
        src->readBlock(buf.data(), k);
      io(buf.data(), k);
      if (!sender)
        check(bool(f.write((char *)buf.data(), k)), "Disk write failed");
      check(!mbedtls_sha256_update(&ctx, buf.data(), k));
      j.count += k;
      n -= k;
    }
    if (!sender)
      f.close();
    check(!f.fail(), "File close failed");
    unsigned char digest[32], peer[32];
    check(!mbedtls_sha256_finish(&ctx, digest));
    copy_n(digest, 32, peer);
    io(peer, 32);
    check(equal(peer, peer + 32, digest), "Checksum mismatch");
    if (!sender && j.verifyDisk) {
      pending.push_back({p, size, {}});
      copy_n(peer, 32, pending.back().digest.begin());
    }
  }
  void sendTree(Source &src) {
    j.poll();
    number(src.name.size());
    io(src.name.data(), src.name.size());
    number(src.file.dir ? UINT64_MAX : src.file.size);
    if (src.file.dir) {
      for (auto &child : src.children)
        sendTree(*child);
      number(0);
    } else
      stream({}, src.file.size, &src.file);
  }
  string node(fs::path p, int depth = 0) {
    j.poll();
    string name;
    U len = number(0);
    if (!len) {
      check(depth > 0);
      return "";
    }
    check(len <= 255 && depth <= 64 && ++entries <= maxEntries,
          "Invalid folder tree");
    name.resize(len);
    io(name.data(), len);
    safeName(name);
    {
      if (depth == 0)
        check(
            !fs::exists(fs::symlink_status(p.parent_path() / fs::u8path(name))),
            "Destination already exists. Choose another folder.");
      p /= fs::u8path(name);
      check(!fs::exists(fs::symlink_status(p)), "Duplicate filename");
    }
    U n = number(0);
    if (n == UINT64_MAX) {
      check(fs::create_directory(p), "Cannot create folder");
      while (!node(p, depth + 1).empty()) {
      }
    } else
      stream(p, n);
    return name;
  }
  void run(fs::path p, const string &password, Snapshot *snapshot = nullptr,
           Chain *pinned = nullptr) {
    Chain local;
    Chain &dest = pinned ? *pinned : local;
    if (!sender && !pinned)
      p = dest.lock(p, true);
    start(password);
    j.total = number(j.total);
    check(j.total <= INT64_MAX);
    if (sender) {
      ack();
      j.say("Sending");
      check(snapshot != nullptr);
      sendTree(snapshot->root);
      check(j.count == j.total, "Source changed");
      j.say("Waiting for verification...");
      waitForSave();
    } else {
      U needed = j.total + maxEntries * 8192;
#ifndef _WIN32
      struct statvfs stats{};
      check(!statvfs(p.c_str(), &stats) &&
                (!stats.f_files || stats.f_favail > maxEntries * 2),
            "Insufficient free file entries");
#endif
      check(fs::space(p).available >= needed, "Not enough free disk space");
      unsigned char rand[12];
      check(!mbedtls_ctr_drbg_random(&rng, rand, sizeof rand));
      string tmp = ".wiredrop-";
      for (auto c : rand)
        tmp += to_string(c) + "-";
      auto stage = p / (tmp + ".part");
      Stage temp;
      temp.create(stage, dest);
      ack();
      j.say("Receiving");
      auto name = fs::u8path(node(stage));
      check(j.total == j.count, "Incomplete transfer");
      j.poll();
      if (j.verifyDisk)
        verifySaved(Clock::now() - chrono::seconds(4));
      auto from = stage / name, to = p / name;
#ifdef _WIN32
      check(MoveFileW(from.c_str(), to.c_str()),
            "Cannot save. Check for an existing name.");
#else
      check(!renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(),
                       RENAME_NOREPLACE),
            "Cannot save. Check for an existing name.");
#endif
      try {
        ack();
      } catch (...) {
        j.say(j.verifyDisk ? "Saved and verified. Sender did not get confirmation."
                           : "Saved. Disk check skipped. Sender did not get confirmation.");
        return;
      }
    }
    j.say(sender ? "Transfer complete. Sharing stopped."
                 : j.verifyDisk ? "Saved and verified." : "Saved. Stream verified, disk check skipped.");
  }
};
void execute(Job &j, bool sender, Net net, string ip, string pass,
             string path) {
  try {
    check(validCode(pass) && !path.empty(), "Enter a valid share key and path");
    fs::path p = fs::absolute(fs::u8path(path)).lexically_normal();
    if (p.filename().empty())
      p = p.parent_path();
    bool found = false;
    for (auto n : networks())
      if (n.ip == net.ip && n.mask == net.mask)
        found = true;
    check(found, "Select an active private LAN address");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(net.ip);
    addr.sin_port = htons(sender ? 45454 : 0);
    Sock s(socket(AF_INET, SOCK_STREAM, 0));
    s.setup();
#ifdef _WIN32
    int yes = 1;
    check(!setsockopt(s.fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&yes,
                      sizeof yes));
#else
    int yes = 1;
    setsockopt(s.fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#endif
    check(!::bind(s.fd, (sockaddr *)&addr, sizeof addr),
          "Cannot bind LAN address. Port busy?");
    if (sender) {
      j.say("Checking selection...");
      Snapshot snapshot;
      snapshot.load(j, p);
      check(!listen(s.fd, 8));
      j.say("Sharing on " + net.label() + "   |   Waiting for receiver...");
      while (true) {
        j.waitIO(s.fd, false, true);
        sockaddr_in remote{};
        socklen_t len = sizeof remote;
        auto incoming = accept(s.fd, (sockaddr *)&remote, &len);
        if (incoming == INVALID_SOCKET) {
          j.poll();
          this_thread::sleep_for(chrono::milliseconds(100));
          continue;
        }
        Sock client(incoming);
        if (!net.allows(ntohl(remote.sin_addr.s_addr)))
          continue;
        client.setup();
        Transfer session(j, client.fd, true);
        try {
          session.run(p, pass, &snapshot);
        } catch (const runtime_error &) {
          if (session.authenticated || j.stop)
            throw;
          j.say("Connection rejected. Still sharing on " + net.label());
          this_thread::sleep_for(chrono::milliseconds(200));
          continue;
        }
        break;
      }
    } else {
      Chain destination;
      p = destination.lock(p, true);
      check(inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) == 1 &&
                net.allows(ntohl(addr.sin_addr.s_addr)),
            "Enter a private IP on the selected subnet");
      addr.sin_port = htons(45454);
      j.say("Connecting...");
      if (connect(s.fd, (sockaddr *)&addr, sizeof addr)) {
        check(again(), "Cannot connect");
        j.waitIO(s.fd, true);
        int e = 0;
        socklen_t len = sizeof e;
        check(!getsockopt(s.fd, SOL_SOCKET, SO_ERROR, (char *)&e, &len) && !e,
              "Cannot connect. Check sender and firewall.");
      }
      Transfer(j, s.fd, false).run(p, pass, nullptr, &destination);
    }
  } catch (const fs::filesystem_error &) {
    j.say("Filesystem error. Check path, permissions and available space.");
  } catch (const exception &e) {
    j.say(e.what());
  }
  j.done = true;
}
