// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <map>

// Mbed TLS stores pointers to the config, RNG and BIO. Keep these at stable
// addresses and transfer ownership of the winning channel as a single unit.
struct Channel {
  SOCKET fd;
  unique_ptr<Sock> accepted;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context rng;
  explicit Channel(SOCKET socket) : fd(socket) {
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&rng);
  }
  Channel(const Channel &) = delete;
  ~Channel() {
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&entropy);
  }
  static int out(void *p, const unsigned char *b, size_t n) {
    int r = send(static_cast<Channel *>(p)->fd, (const char *)b, int(n), 0);
    return r < 0 && again() ? MBEDTLS_ERR_SSL_WANT_WRITE : r;
  }
  static int in(void *p, unsigned char *b, size_t n) {
    int r = recv(static_cast<Channel *>(p)->fd, (char *)b, int(n), 0);
    return r < 0 && again() ? MBEDTLS_ERR_SSL_WANT_READ : r;
  }
  void configure(const string &pw, bool sender) {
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
    const unsigned char id[] = "WireDrop-v1.1.2";
    check(!mbedtls_ssl_conf_psk(&conf, (const unsigned char *)pw.data(),
                                pw.size(), id, sizeof id - 1));
    check(!mbedtls_ssl_setup(&ssl, &conf));
    mbedtls_ssl_set_bio(&ssl, this, out, in, nullptr);
  }
};

// Only the first fully authenticated connection enters Transfer. No candidate
// reads file data or owns the shared job. Expire idle sockets independently.
struct Admission {
  static constexpr size_t capacity = 8;
  static constexpr ptrdiff_t perAddress = 2;
  struct Pending {
    unique_ptr<Sock> socket;
    unsigned ip;
    Clock::time_point expires;
    unique_ptr<Channel> channel;
    bool writing = false;
  };
  vector<Pending> pending;
  struct Window {
    Clock::time_point until{};
    unsigned count = 0;
  };
  map<unsigned, Window> rates;
  bool allow(Net net, unsigned ip, unsigned prior, Clock::time_point now) {
    if (!net.allows(ip) || (prior && ip != prior) || pending.size() >= capacity)
      return false;
    if (count_if(pending.begin(), pending.end(),
                 [ip](const Pending &p) { return p.ip == ip; }) >= perAddress)
      return false;
    for (auto it = rates.begin(); it != rates.end();) {
      if (it->second.until <= now)
        it = rates.erase(it);
      else
        ++it;
    }
    if (rates.size() >= 64 && !rates.count(ip))
      return false;
    auto &w = rates[ip];
    if (w.count == 0)
      w.until = now + chrono::seconds(1);
    return ++w.count <= 4;
  }
};

inline unique_ptr<Channel> admit(Job &j, SOCKET listener, Net net,
                                 const string &pw, unsigned &peerIP,
                                 Clock::time_point until) {
  Admission pool;
  auto &waiting = pool.pending;
#ifndef _WIN32
  check(listener >= 0 && listener < FD_SETSIZE, "Too many open files");
#endif
  for (;;) {
    j.poll();
    auto now = Clock::now();
    check(now < until, "Reconnect window expired");
    fd_set rd, wr;
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    FD_SET(listener, &rd);
    SOCKET highest = listener;
    for (auto &p : waiting) {
      highest = max(highest, p.socket->fd);
      if (p.writing)
        FD_SET(p.socket->fd, &wr);
      else
        FD_SET(p.socket->fd, &rd);
    }
    timeval timeout{0, 100000};
    int rc = select(int(highest + 1), &rd, &wr, nullptr, &timeout);
#ifndef _WIN32
    if (rc < 0 && errno == EINTR)
      continue;
#endif
    check(rc >= 0, "Cannot wait for LAN connections");
    j.poll();
    now = Clock::now();
    check(now < until, "Reconnect window expired");
    // Give every ready handshake one nonblocking turn before accepting more.
    for (auto it = waiting.begin(); it != waiting.end();) {
      auto &p = *it;
      auto fd = p.socket->fd;
      if (now >= p.expires) {
        it = waiting.erase(it);
        continue;
      }
      if (!FD_ISSET(fd, &rd) && !FD_ISSET(fd, &wr)) {
        ++it;
        continue;
      }
      if (!p.channel) {
        char first;
        if (recv(fd, &first, 1, MSG_PEEK) <= 0) {
          it = waiting.erase(it);
          continue;
        }
        p.channel = make_unique<Channel>(fd);
        p.channel->configure(pw, true);
        p.expires = now + chrono::seconds(6);
      }
      int result = mbedtls_ssl_handshake(&p.channel->ssl);
      if (result == 0) {
        j.poll();
        if (Clock::now() >= min(p.expires, until)) {
          it = waiting.erase(it);
          continue;
        }
        peerIP = p.ip;
        p.channel->accepted = move(p.socket);
        return move(p.channel);
      }
      if (result == MBEDTLS_ERR_SSL_WANT_WRITE ||
          result == MBEDTLS_ERR_SSL_WANT_READ) {
        p.writing = result == MBEDTLS_ERR_SSL_WANT_WRITE;
        ++it;
      } else {
        it = waiting.erase(it);
      }
    }
    if (!FD_ISSET(listener, &rd))
      continue;
    for (size_t i = 0; i < Admission::capacity; ++i) {
      sockaddr_in peer{};
      socklen_t len = sizeof peer;
      SOCKET fd = accept(listener, (sockaddr *)&peer, &len);
      if (fd == INVALID_SOCKET) {
        if (!again())
          this_thread::sleep_for(chrono::milliseconds(50));
        break;
      }
      auto client = make_unique<Sock>(fd);
      unsigned ip = ntohl(peer.sin_addr.s_addr);
#ifndef _WIN32
      if (fd >= FD_SETSIZE)
        continue;
#endif
      // The reconnect must authenticate again from the original LAN address.
      if (!pool.allow(net, ip, peerIP, now))
        continue;
      try {
        client->setup();
      } catch (const runtime_error &) {
        continue;
      }
      waiting.push_back({move(client), ip, now + chrono::seconds(1), nullptr});
    }
  }
}
