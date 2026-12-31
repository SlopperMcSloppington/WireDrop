#include "features.h"
#include <FL/Fl.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Choice.H>
#include <FL/Fl_Double_Window.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Text_Display.H>
#include <FL/fl_draw.H>
#include <signal.h>

static void panel(int x, int y, int w, int h, Fl_Color c) {
  fl_color(c);
  fl_rectf(x, y, w, h);
  fl_color(fl_rgb_color(188, 193, 199));
  fl_rect(x, y, w, h);
}
static void button(int x, int y, int w, int h, Fl_Color c) {
  panel(x, y, w, h, c);
  fl_color(FL_WHITE);
  fl_line(x + 1, y + 1, x + w - 2, y + 1);
  fl_color(fl_color_average(c, FL_BLACK, 0.96f));
  fl_rectf(x + 1, y + h / 2, w - 2, h - h / 2 - 1);
}
#include <FL/Fl_Native_File_Chooser.H>
#include <FL/Fl_Progress.H>
#include <FL/Fl_Secret_Input.H>
#include <FL/fl_ask.H>
#include <FL/filename.H>
#include <FL/Fl_Output.H>
#include "tray.h"
struct DropWindow : Fl_Double_Window {
  using Fl_Double_Window::Fl_Double_Window;
  function<void(string)> drop;
  bool pending = false;
  int handle(int ev) override {
    if (ev == FL_DND_ENTER || ev == FL_DND_DRAG)
      return 1;
    if (ev == FL_DND_RELEASE) {
      pending = true;
      return 1;
    }
    if (ev == FL_PASTE && pending) {
      pending = false;
      drop(string(Fl::event_text(), Fl::event_length()));
      return 1;
    }
    return Fl_Double_Window::handle(ev);
  }
};
// This window and its widgets are created and destroyed on the FLTK thread.
// Closing or pressing Escape is equivalent to discarding the staged files.
struct ReviewBox {
  Job &job;
  Fl_Double_Window window{670, 414, "WireDrop - Review download"};
  Fl_Box heading{14, 9, 642, 25, "Review the incoming files"};
  Fl_Box location{14, 34, 642, 24};
  Fl_Browser files{14, 64, 642, 246};
  Fl_Box note{14, 318, 642, 40,
              "Only save files you expected from a trusted sender.\n"
              "This download will be discarded if you don't decide within two "
              "minutes."};
  Fl_Button discard{412, 367, 112, 31, "Discard"};
  Fl_Button save{536, 367, 120, 31, "Save files"};
  static void respond(Fl_Widget *w, void *p) {
    auto &box = *static_cast<ReviewBox *>(p);
    auto pending = Review::Pending;
    box.job.review.compare_exchange_strong(
        pending, w == &box.save ? Review::Accept : Review::Decline);
    box.window.hide();
  }
  explicit ReviewBox(Job &j) : job(j) {
    window.end();
    window.set_modal();
    window.callback(respond, this);
    save.callback(respond, this);
    discard.callback(respond, this);
    for (auto b : {&heading, &location, &note}) {
      b->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_CLIP);
      b->labelsize(13);
    }
    heading.labelfont(FL_HELVETICA_BOLD);
    location.copy_label(
        ("New folder  /  " + j.inbox + "     |     " + to_string(j.files) +
         (j.files == 1 ? " file     |     " : " files     |     ") +
         to_string(j.total) + " bytes")
            .c_str());
    files.format_char(0);
    files.textfont(FL_COURIER);
    files.textsize(13);
    for (const auto &row : j.manifest)
      files.add(row.c_str());
    window.resizable(files);
    window.size_range(670, 414);
    window.show();
    discard.take_focus();
  }
};
struct App {
  DropWindow win{716, 390, "WireDrop 1.1.2"};
  Tray tray{win};
  Fl_Button sendTab{8, 8, 92, 27, "Send"}, recvTab{100, 8, 92, 27, "Receive"},
      verifyTab{192, 8, 92, 27, "Verify file"},
      minimize{620, 8, 88, 27, "To tray"};
  Fl_Choice local{397, 9, 216, 25, "Local address "};
  Fl_Box header{8, 43, 700, 26};
  Fl_Input addr{116, 77, 440, 25, "Sender IP "};
  Fl_Button copyIP{563, 77, 145, 25, "Copy address"};
  Fl_Input path{116, 109, 329, 25, "Source "};
  Fl_Button file{451, 109, 105, 25, "Files..."},
      dir{563, 109, 145, 25, "Folder..."};
  Fl_Secret_Input pass{116, 141, 329, 25, "Share key "};
  Fl_Button reveal{451, 141, 105, 25, "Show key"},
      copyKey{563, 141, 145, 25, "Copy key"};
  Fl_Button details{116, 173, 170, 25, "Copy IP and key"};
  Fl_Check_Button compress{298, 173, 171, 25, "Compress data"};
  Fl_Input expiry{603, 173, 105, 25, "Expiry (min) "};
  Fl_Check_Button verify{116, 173, 333, 25,
                         "Verify file after transfer (SHA-256)"};
  Fl_Box space{452, 173, 256, 25};
  Fl_Input limit{116, 205, 106, 25, "Limit (KiB/s) "};
  Fl_Box note{232, 205, 476, 25,
              "0 = unlimited    |    Private LAN    |    TCP 45454"};
  Fl_Input expected{116, 141, 592, 25, "Expected hash "};
  Fl_Output result{116, 173, 440, 25, "SHA-256 "};
  Fl_Button copyHash{563, 173, 145, 25, "Copy hash"};
  Fl_Progress bar{8, 244, 437, 29};
  Fl_Button pause{451, 244, 105, 29, "Pause"},
      go{563, 244, 145, 29, "Start sharing"};
  Fl_Box info{8, 282, 700, 26, "Ready"}, stats{8, 310, 700, 27},
      footer{8, 349, 700, 31};
  vector<Net> nets = networks();
  vector<string> selection;
  string dest;
  int page = 0;
  unique_ptr<Job> job;
  unique_ptr<ReviewBox> review;
  thread worker;
  bool busy() { return worker.joinable(); }
  static void visible(Fl_Widget &w, bool yes) {
    if (yes)
      w.show();
    else
      w.hide();
  }
  void clearVerification() {
    result.value("");
    info.label("Ready");
    stats.label("");
    bar.value(0);
    bar.label("");
    bar.redraw();
  }
  void setPath(string p) {
    path.value(p.c_str());
    if (page == 1)
      space.copy_label(spaceText(p).c_str());
    if (page == 2)
      clearVerification();
  }
  void showSelection() {
    setPath(selection.empty() ? ""
            : selection.size() == 1
                ? selection.front()
                : to_string(selection.size()) +
                      " items selected (send as one folder)");
    path.readonly(selection.size() > 1);
  }
  void mode(int p) {
    if (busy())
      return;
    if (page == 1)
      dest = path.value();
    if (page == 0 && selection.size() < 2) {
      selection.clear();
      if (*path.value())
        selection.push_back(path.value());
    }
    page = p;
    bool send = p == 0, receive = p == 1, hash = p == 2;
    visible(local, !hash);
    visible(addr, !hash);
    visible(copyIP, send);
    visible(file, !receive);
    visible(dir, !hash);
    visible(pass, !hash);
    visible(copyKey, send);
    visible(reveal, !hash);
    visible(details, send);
    visible(compress, send);
    visible(expiry, send);
    visible(verify, receive);
    visible(space, receive);
    visible(limit, !hash);
    visible(note, !hash);
    visible(expected, hash);
    visible(result, hash);
    visible(copyHash, hash);
    visible(pause, !hash);
    for (auto b : {&sendTab, &recvTab, &verifyTab})
      b->color(FL_WHITE);
    (send      ? sendTab
     : receive ? recvTab
               : verifyTab)
        .color(fl_rgb_color(217, 231, 246));
    header.label(send ? "   Share once   /   Choose files or drop them here"
                 : receive ? "   Download   /   Paste an IP and key together "
                             "or enter them separately"
                           : "   Local SHA-256   /   Enter an expected hash to "
                             "compare, or leave it blank");
    path.label(send ? "Source " : receive ? "Destination " : "File ");
    path.resize(116, 109, send ? 329 : 440, 25);
    path.readonly(false);
    file.resize(hash ? 563 : 451, 109, hash ? 145 : 105, 25);
    file.label(hash ? "Choose file..." : "Files...");
    if (send)
      showSelection();
    else
      setPath(receive ? dest : "");
    addr.resize(116, 77, send ? 440 : 592, 25);
    addr.readonly(send);
    addr.value(send && !nets.empty() ? nets[local.value()].label().c_str()
                                     : "");
    pass.resize(116, 141, send ? 329 : 440, 25);
    reveal.resize(send ? 451 : 563, 141, send ? 105 : 145, 25);
    pass.value("");
    pass.readonly(send);
    pass.type(FL_SECRET_INPUT);
    reveal.label("Show key");
    expected.value("");
    clearVerification();
    go.label(send ? "Start sharing" : receive ? "Download" : "Calculate");
    pause.deactivate();
    footer.label(
        send ? "   A new key is generated when sharing starts. Expiry "
               "applies while waiting."
        : receive
            ? "   Choose a downloads folder. Review the files before saving."
            : "   Checks stay on this computer. Drop a file "
              "anywhere in this window.");
    win.redraw();
  }
  void choose(vector<string> paths) {
    if (busy() || paths.empty())
      return;
    if (page == 0) {
      selection = move(paths);
      showSelection();
    } else if (paths.size() == 1) {
      setPath(paths.front());
    } else
      info.label("Select just one file or folder here.");
  }
  void drop(string text) {
    vector<string> paths;
    istringstream lines(text);
    string s;
    while (getline(lines, s)) {
      if (!s.empty() && s.back() == '\r')
        s.pop_back();
      if (s.empty() || s[0] == '#')
        continue;
      if (s.rfind("file://", 0) == 0) {
        s.erase(0, 7);
        if (s.rfind("localhost/", 0) == 0)
          s.erase(0, 9);
        if (s.empty() || s.front() != '/')
          return;
        fl_decode_uri(s.data());
        s.resize(strlen(s.c_str()));
#ifdef _WIN32
        if (s.size() > 2 && s[2] == ':')
          s.erase(0, 1);
#endif
      }
      if (!fs::u8path(s).is_absolute())
        return;
      paths.push_back(s);
    }
    choose(move(paths));
  }
  void enable(bool yes) {
    for (int i = 0; i < win.children(); i++) {
      auto w = win.child(i);
      if (w == &go || w == &minimize || w == &bar || w == &info ||
          w == &stats || w == &footer || w == &pause || w == &reveal ||
          w == &copyKey || w == &copyIP || w == &details || w == &pass)
        continue;
      if (yes)
        w->activate();
      else
        w->deactivate();
    }
    pass.readonly(!yes || page == 0);
    if (nets.size() < 2)
      local.deactivate();
  }
  void action(Fl_Widget *w) {
    if (w == &minimize) {
      if (!tray.minimize())
        info.label("No system tray detected. Use the normal minimise button.");
      return;
    }
    if (w == &sendTab || w == &recvTab || w == &verifyTab) {
      mode(w == &sendTab ? 0 : w == &recvTab ? 1 : 2);
      return;
    }
    if (w == &local && page == 0 && !nets.empty())
      addr.value(nets[local.value()].label().c_str());
    if (w == &path && page == 1)
      space.copy_label(spaceText(path.value()).c_str());
    if (page == 2 && (w == &path || w == &expected))
      clearVerification();
    if (w == &addr && page == 1) {
      istringstream data(addr.value());
      string ip, k;
      if (data >> ip >> k && validCode(k)) {
        addr.value(ip.c_str());
        pass.value(k.c_str());
      }
    }
    if (w == &copyKey || w == &copyIP || w == &details || w == &copyHash) {
      string s = w == &copyHash ? result.value()
                 : w == &copyIP ? addr.value()
                                : pass.value();
      if (s.empty()) {
        info.label("Nothing to copy yet.");
        return;
      }
      if (w == &details)
        s = string(addr.value()) + " " + s;
      Fl::copy(s.c_str(), s.size(), 1);
      info.label("Copied to clipboard.");
      return;
    }
    if (w == &reveal) {
      bool show = pass.type() == FL_SECRET_INPUT;
      pass.type(show ? FL_NORMAL_INPUT : FL_SECRET_INPUT);
      pass.redraw();
      reveal.label(show ? "Hide key" : "Show key");
    }
    if (w == &file || w == &dir) {
      Fl_Native_File_Chooser c;
      c.type(w == &dir   ? Fl_Native_File_Chooser::BROWSE_DIRECTORY
             : page == 0 ? Fl_Native_File_Chooser::BROWSE_MULTI_FILE
                         : Fl_Native_File_Chooser::BROWSE_FILE);
      c.title(w == &dir ? "Select folder" : "Select files");
      if (!c.show()) {
        vector<string> picked;
        for (int i = 0; i < c.count(); i++)
          if (c.filename(i))
            picked.push_back(c.filename(i));
        choose(move(picked));
      }
      return;
    }
    if (w == &pause && busy()) {
      job->paused = !job->paused;
      pause.label(job->paused ? "Resume" : "Pause");
      return;
    }
    if (w != &go)
      return;
    if (busy()) {
      job->stop = true;
      go.deactivate();
      return;
    }
    check(*path.value(), "Choose a path first");
    if (page == 1)
      footer.label("   Files stay in a new private folder. Review the list "
                   "before saving.");
    job = make_unique<Job>();
    clearVerification();
    if (page == 2)
      worker = thread(hashFile, ref(*job), string(path.value()),
                      string(expected.value()));
    else {
      check(!nets.empty(), "Connect to a private LAN and reopen WireDrop");
      job->verifyDisk = verify.value();
      job->compress = compress.value();
      job->limit = optionValue(limit.value(), 16, 1048576);
      if (page == 0) {
        job->expiry = optionValue(expiry.value(), 1, 10080);
        if (selection.size() > 1)
          job->paths = selection;
        pass.value(generateCode().c_str());
      } else
        check(validCode(pass.value()), "Enter the 32-character share key");
      worker = thread(execute, ref(*job), page == 0, nets[local.value()],
                      string(addr.value()), string(pass.value()),
                      string(path.value()));
    }
    go.label("Cancel");
    enable(false);
  }
  void update() {
    if (!busy())
      return;
    bool done = job->done;
    if (!done && !review && job->review == Review::Pending) {
      tray.restore();
      review = make_unique<ReviewBox>(*job);
    }
    info.copy_label(job->readStatus().c_str());
    if (job->active)
      pause.activate();
    else
      pause.deactivate();
    U n = job->verifying ? job->verified.load() : job->count.load(),
      total = job->total;
    double pct = total ? 100. * n / total : 0;
    bar.value(pct);
    char label[130];
    snprintf(label, sizeof label, "%s%.1f%%   |   %.2f / %.2f MiB",
             job->verifying ? "Checking  " : "", pct, n / 1048576.,
             total / 1048576.);
    bar.copy_label(label);
    if ((job->connected || page == 2) && !done) {
      double elapsed = max(
          .1, chrono::duration<double>(Clock::now() - job->started).count());
      double rate = job->count / elapsed;
      snprintf(label, sizeof label,
               "%.2f MiB/s   |   %.0f s elapsed   |   %.0f s remaining   |   "
               "%u reconnects",
               rate / 1048576., elapsed,
               rate && !job->verifying ? (total - n) / rate : 0,
               job->reconnects.load());
      stats.copy_label(label);
    }
    if (done) {
      worker.join();
      review.reset();
      if (page == 1 && job->success)
        footer.copy_label(
            ("   Saved inside the destination  /  " + job->inbox).c_str());
      enable(true);
      go.activate();
      pause.deactivate();
      pause.label("Pause");
      go.label(page == 0   ? "Start sharing"
               : page == 1 ? "Download"
                           : "Calculate");
      pass.value("");
      pass.type(FL_SECRET_INPUT);
      reveal.label("Show key");
      if (page == 2)
        result.value(job->digest.c_str());
      if (page == 1)
        space.copy_label(spaceText(path.value()).c_str());
      if (job->success)
        bar.value(100);
      bar.label(!job->success                   ? "Stopped"
                : page == 2                     ? "Calculated"
                : page == 1 && !job->verifyDisk ? "Stream verified"
                                                : "Complete");
      stats.copy_label(job->summary().c_str());
      win.redraw();
    }
  }
  static void tick(void *p) {
    ((App *)p)->update();
    Fl::repeat_timeout(.15, tick, p);
  }
  App() {
    win.end();
    win.drop = [this](string s) {
      try {
        drop(s);
      } catch (...) {
        info.label("Could not open dropped paths");
      }
    };
    for (int i = 0; i < win.children(); i++) {
      auto w = win.child(i);
      w->labelsize(13);
      w->labelcolor(fl_rgb_color(42, 46, 51));
      w->selection_color(fl_rgb_color(64, 120, 181));
      w->callback(
          [](Fl_Widget *w, void *p) {
            auto a = (App *)p;
            try {
              a->action(w);
            } catch (const exception &e) {
              a->info.copy_label(e.what());
            }
          },
          this);
    }
    auto field = (Fl_Boxtype)(FL_FREE_BOXTYPE + 1);
    for (auto b : {&sendTab, &recvTab, &verifyTab, &minimize, &copyIP, &file,
                   &dir, &copyKey, &reveal, &details, &pause, &go, &copyHash}) {
      b->box(FL_FREE_BOXTYPE);
      b->down_box(field);
      b->color(fl_rgb_color(249, 249, 249), fl_rgb_color(217, 231, 246));
    }
    for (Fl_Input *i : {&addr, &path, (Fl_Input *)&pass, &limit, &expiry,
                        &expected, (Fl_Input *)&result}) {
      i->box(field);
      i->textsize(13);
    }
    local.box(field);
    local.color(FL_WHITE);
    local.textsize(13);
    for (auto n : nets)
      local.add(n.label().c_str());
    if (!nets.empty())
      local.value(0);
    for (auto b : {&header, &footer}) {
      b->box(FL_FLAT_BOX);
      b->color(fl_rgb_color(224, 228, 233));
    }
    header.labelfont(FL_HELVETICA_BOLD);
    for (auto b : {&header, &info, &stats, &footer, &space})
      b->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_CLIP);
    bar.box(field);
    bar.color(FL_WHITE);
    bar.selection_color(fl_rgb_color(180, 212, 242));
    bar.maximum(100);
    expiry.value("30");
    limit.value("0");
    verify.value(1);
    expected.when(FL_WHEN_CHANGED);
    addr.when(FL_WHEN_CHANGED);
    path.when(FL_WHEN_CHANGED);
    mode(0);
    enable(true);
    win.show();
    Fl::add_timeout(.15, tick, this);
  }
  ~App() {
    Fl::remove_timeout(tick, this);
    if (busy()) {
      job->stop = true;
      worker.join();
    }
  }
};
int main() {
#ifdef _WIN32
  WSADATA data;
  if (WSAStartup(MAKEWORD(2, 2), &data))
    return 1;
#else
  signal(SIGPIPE, SIG_IGN);
#endif
  Fl::background(242, 243, 245);
  Fl::set_boxtype(FL_FREE_BOXTYPE, button, 1, 1, 2, 2);
  Fl::set_boxtype((Fl_Boxtype)(FL_FREE_BOXTYPE + 1), panel, 4, 1, 8, 2);
  Fl::set_boxtype((Fl_Boxtype)(FL_FREE_BOXTYPE + 2), panel, 10, 8, 20, 16);
  Fl::background2(255, 255, 255);
  Fl::set_color(FL_INACTIVE_COLOR, 95, 102, 110);
  App app;
  return Fl::run();
}
