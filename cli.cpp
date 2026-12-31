// SPDX-License-Identifier: GPL-3.0-only
#include "features.h"
#ifndef _WIN32
#include <poll.h>
#endif

// Signal handlers only request cancellation. Restore the terminal on the
// main thread, including when an input operation throws or is interrupted.
static atomic<bool> interrupted{false};
static_assert(atomic<bool>::is_always_lock_free);
void cancelJob(int) { interrupted.store(true); }
#ifdef _WIN32
BOOL WINAPI consoleInterrupt(DWORD event) {
  if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
    return FALSE;
  cancelJob(0);
  return TRUE;
}
#endif
void handleInterrupts() {
#ifdef _WIN32
  if (GetConsoleCP())
    check(SetConsoleCtrlHandler(consoleInterrupt, TRUE), "Cannot handle Ctrl+C");
  signal(SIGTERM, cancelJob);
#else
  struct sigaction action{};
  action.sa_handler = cancelJob;
  sigemptyset(&action.sa_mask);
  check(sigaction(SIGINT, &action, nullptr) == 0 &&
            sigaction(SIGTERM, &action, nullptr) == 0,
        "Cannot handle cancellation");
#endif
}
struct HiddenInput {
#ifdef _WIN32
  HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
  DWORD mode{};
  bool tty = GetConsoleMode(input, &mode);
  HiddenInput() {
    if (tty)
      check(SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT),
            "Cannot hide input");
  }
  ~HiddenInput() {
    if (tty)
      SetConsoleMode(input, mode);
  }
#else
  termios mode{};
  bool tty = isatty(STDIN_FILENO);
  HiddenInput() {
    if (tty) {
      check(tcgetattr(STDIN_FILENO, &mode) == 0,
            "Cannot read terminal settings");
      auto hidden = mode;
      hidden.c_lflag &= ~ECHO;
      check(tcsetattr(STDIN_FILENO, TCSANOW, &hidden) == 0,
            "Cannot hide input");
    }
  }
  ~HiddenInput() {
    if (!tty)
      return;
    int action = interrupted ? TCSAFLUSH : TCSANOW;
    while (tcsetattr(STDIN_FILENO, action, &mode) < 0 && errno == EINTR) {
    }
  }
#endif
};
string promptKey() {
  string line;
  {
    HiddenInput hidden;
    cerr << "Share key: " << flush;
    // Bound the key length even for redirected input. Poll interactive
    // terminals so a cancellation just before a read still wakes the prompt.
    while (!interrupted && line.size() <= 33) {
      char c;
#ifdef _WIN32
      if (hidden.tty) {
        DWORD ready = WaitForSingleObject(hidden.input, 100);
        if (ready == WAIT_TIMEOUT)
          continue;
        INPUT_RECORD event{};
        DWORD got = 0;
        check(ready == WAIT_OBJECT_0 &&
                  ReadConsoleInputW(hidden.input, &event, 1, &got) && got,
              "Cannot read share key");
        if (event.EventType != KEY_EVENT || !event.Event.KeyEvent.bKeyDown)
          continue;
        auto &key = event.Event.KeyEvent;
        wchar_t ch = key.uChar.UnicodeChar;
        if (!ch)
          continue;
        if (ch == L'\r' || ch == L'\n')
          break;
        if (ch == L'\b') {
          line.resize(line.size() - min<size_t>(line.size(), key.wRepeatCount));
          continue;
        }
        check(ch < 128 && key.wRepeatCount <= 32 - line.size(),
              "Expected a 32-character share key");
        line.append(key.wRepeatCount, char(ch));
        continue;
      }
      if (!cin.get(c))
        break;
#else
      pollfd input{STDIN_FILENO, POLLIN, 0};
      int ready = ::poll(&input, 1, 100);
      if (!ready || (ready < 0 && errno == EINTR))
        continue;
      check(ready > 0, "Cannot read share key");
      auto got = ::read(STDIN_FILENO, &c, 1);
      if (got < 0 && errno == EINTR)
        continue;
      check(got >= 0, "Cannot read share key");
      if (!got)
        break;
#endif
      if (c == '\n')
        break;
      line.push_back(c);
    }
  }
  cerr << "\n";
  check(!interrupted, "Cancelled");
  if (!line.empty() && line.back() == '\r')
    line.pop_back();
  check(validCode(line), "Expected a 32-character share key");
  return line;
}
int runCLI(vector<string> args) {
#ifdef _WIN32
  WSADATA w;
  check(!WSAStartup(MAKEWORD(2, 2), &w));
#else
  signal(SIGPIPE, SIG_IGN);
#endif
  if (args.empty() || args[0] == "--help") {
    cout << "WireDrop 1.1.2\n  --send FILE [FILE ...] [--compress] [--expire "
            "MIN]\n  --receive IP --destination DIR [--no-verify] [--accept]\n "
            " --verify "
            "FILE [SHA256]\n  --list\nNetwork options: --bind LOCAL_IP --limit "
            "KiB/s (0 or >=16)\nEnter the receive key on stdin. During "
            "transfer press p then Enter to pause/resume, q to cancel.\n"
            "Review downloads before saving. Use --accept to pre-approve "
            "an expected transfer in a script.\n";
    return 0;
  }
  auto nets = networks();
  if (args[0] == "--list") {
    for (auto n : nets)
      cout << n.label() << "\n";
    return 0;
  }
  handleInterrupts();
  Job j;
  thread worker;
  string cmd = args[0], ip, path, local, key;
  bool sender = cmd == "--send";
  if (cmd == "--verify") {
    check((args.size() == 2 || args.size() == 3) && !args[1].empty() &&
              args[1].rfind("--", 0) != 0,
          "Use --verify FILE [SHA256]");
    worker = thread(hashFile, ref(j), args[1], args.size() == 3 ? args[2] : "");
  } else {
    check(sender || cmd == "--receive", "Unknown option. See --help");
    size_t i = 1;
    auto value = [&](const char *message) {
      check(i < args.size() && !args[i].empty() && args[i].rfind("--", 0) != 0,
            message);
      return args[i++];
    };
    if (!sender)
      ip = value("Missing sender IP after --receive");
    while (i < args.size()) {
      auto a = args[i++];
      if (a == "--bind")
        local = value("Missing local IP after --bind");
      else if (a == "--limit")
        j.limit =
            optionValue(value("Missing KiB/s after --limit"), 16, 1048576);
      else if (sender && a == "--expire")
        j.expiry =
            optionValue(value("Missing minutes after --expire"), 1, 10080);
      else if (sender && a == "--compress")
        j.compress = true;
      else if (!sender && a == "--accept")
        j.autoAccept = true;
      else if (!sender && a == "--no-verify")
        j.verifyDisk = false;
      else if (!sender && a == "--destination")
        path = value("Missing folder after --destination");
      else if (sender && a.rfind("--", 0) != 0)
        j.paths.push_back(a);
      else
        throw runtime_error("Invalid option. See --help");
    }
    if (sender && !j.paths.empty())
      path = j.paths.front();
    check(!path.empty(), sender ? "Missing file after --send"
                                : "Missing --destination folder");
    in_addr remote{};
    check(sender || inet_pton(AF_INET, ip.c_str(), &remote) == 1,
          "Invalid IPv4 address");
    auto adapter = find_if(nets.begin(), nets.end(), [&](Net n) {
      return (local.empty() || n.label() == local) &&
             (sender || n.allows(ntohl(remote.s_addr)));
    });
    check(adapter != nets.end(),
          "No matching private LAN address. Check --list.");
    if (sender) {
      key = generateCode();
      cout << "IP: " << adapter->label() << "\nKey: " << key << endl;
    } else {
#ifdef _WIN32
      DWORD consoleMode;
      bool interactive =
          GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &consoleMode);
#else
      bool interactive = isatty(STDIN_FILENO);
#endif
      check(
          interactive || j.autoAccept,
          "Review requires a terminal. Use --accept for an expected transfer.");
      cerr << spaceText(path) << "\n";
      key = promptKey();
    }
    worker = thread(execute, ref(j), sender, *adapter, ip, key, path);
  }
  bool shown = false;
  while (!j.done) {
    if (!shown && j.review == Review::Pending) {
      shown = true;
#ifdef _WIN32
      FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE));
#else
      tcflush(STDIN_FILENO, TCIFLUSH);
#endif
      cerr << "\nReview files for " << j.inbox << "\n";
      for (const auto &line : j.manifest)
        cerr << line << "\n";
      cerr << "Save these files? Enter y to save or n to discard within two "
              "minutes. "
           << flush;
    }
    if (interrupted)
      j.stop = true;
#ifdef _WIN32
    auto input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    if (GetConsoleMode(input, &mode) &&
        WaitForSingleObject(input, 0) == WAIT_OBJECT_0) {
      INPUT_RECORD record;
      DWORD got;
      if (ReadConsoleInputW(input, &record, 1, &got) && got &&
          record.EventType == KEY_EVENT && record.Event.KeyEvent.bKeyDown) {
        auto c = record.Event.KeyEvent.uChar.UnicodeChar;
#else
    fd_set keys;
    FD_ZERO(&keys);
    FD_SET(0, &keys);
    timeval now{};
    if (isatty(0) && select(1, &keys, nullptr, nullptr, &now) > 0) {
      char c;
      if (read(0, &c, 1) == 1) {
#endif
        if (shown && j.review == Review::Pending &&
            (c == 'y' || c == 'Y' || c == 'n' || c == 'N')) {
          auto pending = Review::Pending;
          j.review.compare_exchange_strong(pending, (c == 'y' || c == 'Y')
                                                        ? Review::Accept
                                                        : Review::Decline);
        }
        if (c == 'p' && !shown)
          j.paused = !j.paused;
        if (c == 'q')
          j.stop = true;
      }
    }
    if (!shown)
      cerr << "\r" << left << setw(52) << j.readStatus() << " "
           << (j.verifying ? j.verified.load() : j.count.load()) << "/"
           << j.total << " bytes    " << flush;
    j.waitForCompletion(chrono::milliseconds(200));
  }
  worker.join();
  cerr << "\n" << j.readStatus() << "\n" << j.summary() << "\n";
  if (j.success && !j.inbox.empty())
    cerr << "Saved in " << j.inbox << " inside the destination.\n";
  if (!j.digest.empty())
    cout << j.digest << "\n";
  return j.success ? 0 : 1;
}
#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
#else
int main(int argc, char **argv) {
#endif
  try {
    vector<string> args;
    for (int i = 1; i < argc; i++)
      args.push_back(fs::path(argv[i]).u8string());
    return runCLI(args);
  } catch (const exception &e) {
    cerr << e.what() << "\n";
    return 2;
  }
}
