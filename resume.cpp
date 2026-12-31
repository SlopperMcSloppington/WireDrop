// SPDX-License-Identifier: GPL-3.0-only
// Linux socket-pair integration test, run from an empty temporary directory.
#include "features.h"
#include <cassert>

// Exercise the actual verification frames without waiting for a slow disk.
// Drop the first connection after two progress messages, then send a third
// update and a final confirmation over the replacement socket.
static void resumeDuringVerification() {
  int first[2], next[2];
  check(!socketpair(AF_UNIX, SOCK_STREAM, 0, first));
  check(!socketpair(AF_UNIX, SOCK_STREAM, 0, next));
  Job tx, rx;
  tx.total = 300;
  auto key = generateCode();
  U seq[2]{};
  auto peer = [&](int side, Job &job) {
    Sock sock(first[side]);
    check(!fcntl(sock.fd, F_SETFL, O_NONBLOCK));
    Transfer session(job, sock.fd, side == 0);
    session.secret = key;
    session.start(key);
    bool used = false;
    session.reopen = [&](Clock::time_point) {
      assert(!used);
      used = true;
      auto replacement = make_unique<Sock>(next[side]);
      check(!fcntl(replacement->fd, F_SETFL, O_NONBLOCK));
      return replacement;
    };
    if (!side) {
      session.waitForSave();
    } else {
      session.reportProgress(100);
      session.reportProgress(200);
      while (tx.verified < 200)
        this_thread::sleep_for(chrono::milliseconds(1));
      shutdown(sock.fd, SHUT_RDWR);
      session.reportProgress(300);
      unsigned char saved = 1;
      session.io(&saved, 1, false);
    }
    seq[side] = session.sequence;
  };
  thread sender(peer, 0, ref(tx)), receiver(peer, 1, ref(rx));
  sender.join();
  receiver.join();
  assert(tx.verified == 300 && tx.verifyDisk && tx.reconnects == 1 &&
         rx.reconnects == 1 && seq[0] == seq[1]);
  cout << "Reconnected during disk verification, progress and counters match"
       << endl;
}

int main() {
  signal(SIGPIPE, SIG_IGN);
  resumeDuringVerification();
  int first[2], next[2];
  check(!socketpair(AF_UNIX, SOCK_STREAM, 0, first));
  check(!socketpair(AF_UNIX, SOCK_STREAM, 0, next));
  fs::create_directory("batch");
  fs::create_directory("out");
  fs::permissions("out", fs::perms::owner_all);
  ofstream("batch/empty");
  ofstream("small") << "wire";
  ofstream f("batch/big");
  for (int i = 0; i < 24; i++)
    f << string(262144, char(i));
  f.close();
  Job a, b;
  b.autoAccept = true;
  a.compress = true;
  a.limit = 4096;
  a.paths = {"batch/", "small"};
  a.paused = true;
  string key = generateCode();
  auto work = [&](int side, Job &job) {
    try {
      Sock s(first[side]);
      fcntl(s.fd, F_SETFL, O_NONBLOCK);
      Transfer t(job, s.fd, !side);
      Snapshot snap;
      if (!side)
        snap.loadMany(job, "batch");
      t.reopen = [&](Clock::time_point) {
        auto c = make_unique<Sock>(next[side]);
        fcntl(c->fd, F_SETFL, O_NONBLOCK);
        return c;
      };
      t.run(side ? "out" : "batch", key, side ? nullptr : &snap);
    } catch (exception &e) {
      cerr << e.what() << endl;
      job.say(e.what());
    }
    job.done = true;
  };
  thread tx(work, 0, ref(a)), rx(work, 1, ref(b));
  while (!a.active && !a.done)
    this_thread::sleep_for(chrono::milliseconds(10));
  this_thread::sleep_for(chrono::milliseconds(350));
  assert(!a.count && !b.count);
  a.paused = false;
  while (b.count < 1048576 && !b.done)
    this_thread::sleep_for(chrono::milliseconds(2));
  auto n = b.count.load();
  assert(n >= 1048576);
  shutdown(first[1], SHUT_RDWR);
  tx.join();
  rx.join();
  cout << a.status << " / " << b.status << " resumed after " << n << " bytes"
       << endl;
  assert(a.success && b.success && a.reconnects == 1 && b.reconnects == 1 &&
         a.files == 3 && b.verified == a.total);
  auto box = fs::path("out") / b.inbox;
  auto path = fs::directory_iterator(box)->path();
  assert(fs::exists(path / "batch/empty"));
  for (string item : {"batch/big", "small"}) {
    Job x, y;
    hashFile(x, item, "");
    hashFile(y, (path / item).string(), x.digest);
    assert(x.success && y.success);
  }
}
