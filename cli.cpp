// SPDX-License-Identifier: GPL-3.0-only
#include "features.h"
volatile sig_atomic_t interrupted = 0;
void cancelJob(int) { interrupted = 1; }
string promptKey() {
  cerr << "Share key: " << flush;
#ifdef _WIN32
  auto input = GetStdHandle(STD_INPUT_HANDLE);
  DWORD mode;
  bool tty = GetConsoleMode(input, &mode);
  if (tty)
    check(SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT),
          "Cannot hide input");
#else
  termios mode{};
  bool tty = isatty(STDIN_FILENO);
  if (tty) {
    check(tcgetattr(0, &mode) == 0);
    auto hidden = mode;
    hidden.c_lflag &= ~ECHO;
    check(tcsetattr(0, TCSANOW, &hidden) == 0);
  }
#endif
  string line;
  getline(cin, line);
#ifdef _WIN32
  if (tty)
    SetConsoleMode(input, mode);
#else
  if (tty)
    tcsetattr(0, TCSANOW, &mode);
#endif
  cerr << "\n";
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
    cout << "WireDrop 1.1\n  --send FILE [FILE ...] [--compress] [--expire "
            "MIN]\n  --receive IP --destination DIR [--no-verify]\n  --verify "
            "FILE [SHA256]\n  --list\nNetwork options: --bind LOCAL_IP --limit "
            "KiB/s (0 or >=16)\nEnter the receive key on stdin. During "
            "transfer press p then Enter to pause/resume, q to cancel.\n";
    return 0;
  }
  auto nets = networks();
  if (args[0] == "--list") {
    for (auto n : nets)
      cout << n.label() << "\n";
    return 0;
  }
  Job j;
  thread worker;
  string cmd = args.at(0), ip, path, local, key;
  bool sender = cmd == "--send";
  if (cmd == "--verify") {
    check(args.size() == 2 || args.size() == 3, "Use --verify FILE [SHA256]");
    worker = thread(hashFile, ref(j), args[1], args.size() == 3 ? args[2] : "");
  } else {
    check(sender || cmd == "--receive", "Unknown option. See --help");
    size_t i = 1;
    if (!sender)
      ip = args.at(i++);
    while (i < args.size()) {
      auto a = args[i++];
      if (a == "--bind")
        local = args.at(i++);
      else if (a == "--limit")
        j.limit = optionValue(args.at(i++), 16, 1048576);
      else if (sender && a == "--expire")
        j.expiry = optionValue(args.at(i++), 1, 10080);
      else if (sender && a == "--compress")
        j.compress = true;
      else if (!sender && a == "--no-verify")
        j.verifyDisk = false;
      else if (!sender && a == "--destination")
        path = args.at(i++);
      else if (sender && a.rfind("--", 0) != 0)
        j.paths.push_back(a);
      else
        throw runtime_error("Invalid option. See --help");
    }
    if (sender && !j.paths.empty())
      path = j.paths.front();
    check(!path.empty(), "Missing file or destination");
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
      cerr << spaceText(path) << "\n";
      key = promptKey();
    }
    worker = thread(execute, ref(j), sender, *adapter, ip, key, path);
  }
  signal(SIGINT, cancelJob);
  while (!j.done) {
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
        if (c == 'p')
          j.paused = !j.paused;
        if (c == 'q')
          j.stop = true;
      }
    }
    cerr << "\r" << left << setw(52) << j.readStatus() << " "
         << (j.verifying ? j.verified.load() : j.count.load()) << "/" << j.total
         << " bytes    " << flush;
    this_thread::sleep_for(chrono::milliseconds(200));
  }
  worker.join();
  cerr << "\n" << j.readStatus() << "\n" << j.summary() << "\n";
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
