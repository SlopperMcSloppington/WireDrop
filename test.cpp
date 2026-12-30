#include "core.h"
#include <cassert>
int main() {
  signal(SIGPIPE, SIG_IGN);
  Net n{0xc0a80104, 0xffffff00};
  assert(n.allows(0xc0a80105) && !n.allows(0xc0a80205) &&
         !n.allows(0xc0a801ff) && !n.allows(0x08080808));
  for (auto s : {"..", "con", "a/b", "x:y", "\\test"}) {
    try {
      safeName(s);
      abort();
    } catch (...) {
    }
  }
  fs::create_directories("in/tree/empty");
  fs::create_directories("out");
  ofstream("in/tree/zero");
  ofstream f("in/tree/data");
  for (int i = 0; i < 128; i++)
    f << string(262144, char(i));
  f.close();
  for (int i = 0; i < 4; i++) {
    int sv[2];
    check(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    Job a, b;
    thread t([&] {
      Sock sock(sv[0]);
      try {
        Transfer x(a, sock.fd, true);
        x.scan("in/tree");
        x.run("in/tree", "example pass");
      } catch (exception &e) {
        a.say(e.what());
      }
    });
    thread cancel([&] {
      if (i == 1) {
        while (b.count < 262144 && !b.done)
          this_thread::sleep_for(chrono::milliseconds(1));
        b.stop = true;
      }
    });
    {
      Sock sock(sv[1]);
      try {
        Transfer(b, sock.fd, false).run("out", i ? "example pass" : "bad");
      } catch (exception &e) {
        b.say(e.what());
      }
    }
    b.done = true;
    cancel.join();
    t.join();
    printf("%s | %s\n", a.status.c_str(), b.status.c_str());
    fflush(stdout);
    assert((i == 2) == (b.status == "Saved and verified."));
    if (i < 2)
      assert(fs::is_empty("out"));
  }
  assert(fs::is_directory("out/tree/empty") &&
         fs::file_size("out/tree/zero") == 0);
}
