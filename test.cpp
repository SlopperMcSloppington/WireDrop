#include "core.h"
#include <cassert>
int main() {
  signal(SIGPIPE, SIG_IGN);
  {
    fs::create_directories("original/selected");
    ofstream("original/selected/file") << "A";
    fs::create_directory("alternate");
    ofstream("alternate/file") << "B";
    Snapshot snapshot;
    Job j;
    snapshot.load(j, "original/selected");
    fs::rename("original/selected", "original/saved");
    fs::create_directory_symlink("../alternate", "original/selected");
    unsigned char first = 0;
    snapshot.root.children.at(0)->file.readBlock(&first, 1);
    assert(first == 'A');
    try {
      Snapshot bad;
      Job b;
      bad.load(b, "original/selected/file");
      abort();
    } catch (const runtime_error &) {
    }
    fs::create_directory("destination");
    fs::permissions("destination", fs::perms::owner_all);
    Chain chain;
    auto here = chain.lock("destination", true);
    fs::rename("destination", "moved");
    fs::create_directory_symlink("alternate", "destination");
    {
      Stage stage;
      stage.create(here / "private.part", chain);
      assert(fs::is_directory("moved/private.part") &&
             !fs::exists("alternate/private.part"));
    }
    assert(fs::is_empty("moved"));
    try {
      Chain bad;
      bad.lock("destination", true);
      abort();
    } catch (const runtime_error &) {
    }
    fs::create_directory("limit");
    for (U i = 0; i < maxEntries; i++)
      ofstream(fs::path("limit") / to_string(i));
    try {
      Job b;
      Snapshot bad;
      bad.load(b, "limit");
      abort();
    } catch (const runtime_error &) {
    }
    printf("Pinned paths, link rejection and entry budget passed\n");
  }
  {
    Job many;
    fs::create_directory("another");
    many.paths.emplace_back("another/");
    for (int i = 0; i < 350; ++i)
      many.paths.push_back("limit/" + to_string(i));
    Snapshot batch;
    batch.loadMany(many, many.paths.front());
    assert(batch.root.children.size() == 351 &&
           batch.root.children.front()->name == "another");
    Chain reference;
    reference.lock("limit/0", false);
    assert(batch.parents.pins.size() == reference.pins.size());
    try {
      reference.lock("/", false);
      abort();
    } catch (const runtime_error &) {
    }
    puts("Mixed selection and shared parent handles passed");
  }
  {
    ofstream("growing") << "content";
    Pinned file;
    file.open("growing");
    unsigned char bytes[7];
    file.readBlock(bytes, sizeof bytes);
    assert(file.unchanged());
    ofstream("growing", ios::app) << "added";
    assert(!file.unchanged());
    fs::resize_file("growing", 1);
    assert(!file.unchanged());
    puts("Pinned file size change detected");
  }
  {
    CompressionPolicy policy;
    assert(policy.sample());
    policy.record(1000, 1000);
    assert(policy.sample());
    policy.record(1000, 991);
    for (int i = 0; i < 15; ++i)
      assert(!policy.sample());
    assert(policy.sample());
    policy.record(1000, 990);
    assert(policy.sample());
    Job limited;
    limited.limit = 1024;
    Transfer tx(limited, INVALID_SOCKET, true);
    auto begin = Clock::now();
    tx.pace(262144);
    assert(Clock::now() - begin >= chrono::milliseconds(250));
    tx.pace(131072);
    assert(Clock::now() - begin >= chrono::milliseconds(375));
    puts("Adaptive compression and first/last block pacing passed");
  }
  Net n{0xc0a80104, 0xffffff00};
  assert(n.allows(0xc0a80105) && !n.allows(0xc0a80205) &&
         !n.allows(0xc0a801ff) && !n.allows(0x08080808));
  {
    Admission pool;
    const unsigned a = 0xc0a80105, b = 0xc0a80106;
    auto now = Clock::now();
    assert(pool.allow(n, a, 0, now));
    assert(!pool.allow(n, b, a, now));
    assert(!pool.allow(n, 0xc0a80205, 0, now));
    assert(pool.allow(n, a, a, now));
    pool.pending.resize(Admission::perAddress);
    for (auto &peer : pool.pending)
      peer.ip = a;
    assert(!pool.allow(n, a, 0, now) && pool.allow(n, b, 0, now));
    pool.pending.resize(Admission::capacity);
    assert(!pool.allow(n, b, 0, now));
    pool.pending.clear();
    assert(pool.allow(n, a, 0, now) && pool.allow(n, a, 0, now));
    assert(!pool.allow(n, a, 0, now));
    assert(pool.allow(n, a, 0, now + chrono::seconds(1)));
    for (auto blocked :
         {"/", "/data/.ssh/keys", "/data/Startup", "/data/.config"}) {
      try {
        checkInboxPath(blocked);
        abort();
      } catch (const runtime_error &) {
      }
    }
    puts("Admission budgets, reconnect address and destination checks passed");
  }
  for (auto s : {"..", "con", "a/b", "x:y", "\\test"}) {
    try {
      safeName(s);
      abort();
    } catch (...) {
    }
  }
  fs::create_directories("in/tree/empty");
  fs::create_directories("out");
  fs::permissions("out", fs::perms::owner_all);
  ofstream("in/tree/zero");
  ofstream f("in/tree/data");
  for (int i = 0; i < 128; i++)
    f << string(262144, char(i));
  f.close();
  auto code = generateCode();
  // A valid stream digest must not mask later disk changes.
  {
    Job job;
    job.total = 3;
    Transfer receiver(job, INVALID_SOCKET, false);
    ofstream("staged", ios::binary) << "abc";
    receiver.pending.push_back({"staged", 3, {}});
    check(!mbedtls_sha256(reinterpret_cast<const unsigned char *>("abc"), 3,
                          receiver.pending.front().digest.data(), 0));
    receiver.verifySaved(Clock::now());
    assert(job.verified == 3);
    for (auto changed : {"abd", "ab", "abcd"}) {
      ofstream("staged", ios::binary) << changed;
      try {
        receiver.verifySaved(Clock::now());
        abort();
      } catch (const runtime_error &err) {
        assert(string(err.what()).find("Integrity failed") == 0);
      }
    }
    fs::remove("staged");
    puts("Read-back detects changed, truncated and extended files");
  }
  assert(validCode(code) && !validCode("password"));
  ofstream(".sample") << "expected";
  auto previousMask = umask(0);
  for (int i = 0; i < 6; i++) {
    int sv[2];
    check(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    Job a, b;
    b.verifyDisk = i != 4;
    b.autoAccept = i == 4;
    if (i == 4 || i == 5) {
      fs::create_directory(i == 4 ? "skip" : "single");
      fs::permissions(i == 4 ? "skip" : "single", fs::perms::owner_all);
    }
    const char *input = i == 5 ? ".sample" : "in/tree";
    const char *dest = i == 4 ? "skip" : i == 5 ? "single" : "out";
    thread t([&] {
      Sock sock(sv[0]);
      try {
        Transfer x(a, sock.fd, true);
        Snapshot snap;
        snap.load(a, input);
        x.run(input, code, &snap);
      } catch (exception &e) {
        a.say(e.what());
      }
    });
    thread cancel([&] {
      if (i == 1) {
        while (b.count < 262144 && !b.done)
          this_thread::sleep_for(chrono::milliseconds(1));
        b.stop = true;
      } else if (i >= 2 && !b.autoAccept) {
        while (!b.done && b.review != Review::Pending)
          this_thread::sleep_for(chrono::milliseconds(1));
        assert(b.review == Review::Pending);
        assert(b.inbox.rfind("WireDrop-", 0) == 0);
        assert(!fs::exists(fs::path(dest) / b.inbox));
        assert(b.manifest.size() == (i == 5 ? 1 : 4));
        if (i == 5)
          assert(b.manifest[0].find(".sample") != string::npos);
        b.review = i == 3 ? Review::Decline : Review::Accept;
      }
    });
    {
      Sock sock(sv[1]);
      try {
        Transfer(b, sock.fd, false).run(dest, i ? code : generateCode());
      } catch (exception &e) {
        b.say(e.what());
      }
    }
    b.done = true;
    cancel.join();
    t.join();
    printf("%s | %s\n", a.status.c_str(), b.status.c_str());
    fflush(stdout);
    bool accepted = i == 2 || i >= 4;
    assert(b.success == accepted && a.success == accepted);
    if (i == 2) assert(b.verified == b.total && b.verifying && a.verifying);
    if (i == 4) assert(!b.verifying && b.status.find("Saved. Stream verified") == 0);
    if (i < 2)
      assert(fs::is_empty("out"));
    if (i == 3) {
      assert(!fs::exists(fs::path("out") / b.inbox));
      assert(distance(fs::directory_iterator("out"),
                      fs::directory_iterator{}) == 1);
    }
    if (accepted) {
      auto container = fs::path(dest) / b.inbox;
      assert(fs::is_directory(container));
      auto mode = [](auto path) {
        struct stat st{};
        assert(!stat(path.c_str(), &st));
        assert((st.st_mode & 07777) == (S_ISDIR(st.st_mode) ? 0700 : 0600));
      };
      mode(container);
      for (auto &entry : fs::recursive_directory_iterator(container))
        mode(entry.path());
      if (i == 5)
        assert(!fs::exists("single/.sample") &&
               fs::file_size(container / ".sample") == 8);
      else
        assert(fs::is_directory(container / "tree/empty") &&
               fs::file_size(container / "tree/zero") == 0);
    }
  }
  umask(previousMask);
  puts("Private wrapper, review, decline, modes and single-item isolation "
       "passed");
}
