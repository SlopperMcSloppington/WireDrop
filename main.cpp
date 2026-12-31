#include "core.h"
#include <FL/Fl.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Button.H>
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
struct App {
  Fl_Double_Window win{700, 267, "WireDrop 1.0.2"};
  Fl_Button sendTab{8, 8, 100, 27, "Send"}, recvTab{108, 8, 100, 27, "Receive"};
  Fl_Choice local{351, 9, 185, 25, "Local address "};
  Fl_Button copyIP{543, 9, 149, 25, "Copy address"};
  Fl_Box header{8, 43, 684, 26};
  Fl_Input addr{109, 77, 426, 25, "Sender IP "};
  Fl_Button file{543, 77, 149, 25, "Choose file..."};
  Fl_Input path{109, 109, 426, 25, "Source "};
  Fl_Button dir{543, 109, 149, 25, "Folder..."};
  Fl_Secret_Input pass{109, 141, 426, 25, "Share key "};
  Fl_Button reveal{543, 141, 149, 25, "Show key"};
  Fl_Progress bar{8, 177, 527, 26};
  Fl_Button go{543, 177, 149, 26, "Start sharing"};
  Fl_Box line{8, 212, 684, 1}, info{8, 216, 684, 23, "Ready"},
      hint{8, 238, 684, 21,
           "Private LAN only    |    TCP 45454    |    One download per share"};
  Fl_Check_Button verify{8, 237, 680, 24, "Verify file after transfer (SHA-256)"};
  vector<Net> nets = networks();
  bool sending = true;
  unique_ptr<Job> job;
  thread worker;
  Clock::time_point begin;
  bool timing = false;
  string src, dest;
  void mode(bool send) {
    (sending ? src : dest) = path.value();
    sending = send;
    if (send) {
      hint.show();
      verify.hide();
    } else {
      hint.hide();
      verify.show();
    }
    pass.value("");
    pass.readonly(send);
    pass.type(FL_SECRET_INPUT);
    reveal.label("Show key");
    pass.redraw();
    path.value((send ? src : dest).c_str());
    sendTab.color(send ? fl_rgb_color(217, 231, 246) : FL_WHITE);
    recvTab.color(!send ? fl_rgb_color(217, 231, 246) : FL_WHITE);
    header.label(send ? "   Start sharing to generate a one-time key. Use Show "
                        "key to read it."
                      : "   Download to this computer");
    if (send) {
      file.show();
      addr.readonly(1);
      addr.resize(109, 77, 426, 25);
      addr.value(nets.empty() ? "No private LAN address"
                              : nets[local.value()].label().c_str());
    } else {
      file.hide();
      addr.readonly(0);
      addr.resize(109, 77, 583, 25);
      addr.value("");
    }
    path.label(send ? "Source " : "Destination ");
    go.label(send ? "Start sharing" : "Download");
    win.redraw();
  }
  void action(Fl_Widget *w) {
    if (w == &sendTab || w == &recvTab) {
      if (sending != (w == &sendTab))
        mode(w == &sendTab);
      return;
    }
    if (w == &local && sending)
      mode(true);
    if (w == &copyIP && !nets.empty()) {
      string s = nets[local.value()].label();
      Fl::copy(s.c_str(), s.size(), 1);
    }
    if (w == &reveal) {
      bool show = pass.type() == FL_SECRET_INPUT;
      pass.type(show ? FL_NORMAL_INPUT : FL_SECRET_INPUT);
      pass.redraw();
      reveal.label(show ? "Hide key" : "Show key");
    }
    if (w == &dir || w == &file) {
      Fl_Native_File_Chooser c;
      c.type(w == &file ? Fl_Native_File_Chooser::BROWSE_FILE
                        : Fl_Native_File_Chooser::BROWSE_DIRECTORY);
      c.title(w == &file ? "Select file"
              : sending  ? "Select folder to share"
                         : "Select destination folder");
      if (c.show() == 0 && c.filename())
        path.value(c.filename());
      return;
    }
    if (w != &go)
      return;
    if (worker.joinable()) {
      job->stop = true;
      go.deactivate();
      return;
    }
    if (nets.empty()) {
      info.label(
          "No private LAN address. Connect to a LAN and reopen WireDrop.");
      return;
    }
    if (!*path.value() || (!sending && !validCode(pass.value())) ||
        (!sending && !*addr.value())) {
      info.label(
          "Choose a path. Receiving requires an IP and a 32-character key.");
      return;
    }
    if (sending) {
      try {
        pass.value(generateCode().c_str());
      } catch (...) {
        info.label("Cannot generate a secure key");
        return;
      }
    }
    job = make_unique<Job>();
    job->verifyDisk = verify.value() != 0;
    timing = false;
    bar.value(0);
    bar.label("");
    go.label("Cancel");
    enable(false);
    worker = thread(execute, ref(*job), sending, nets[local.value()],
                    string(addr.value()), string(pass.value()),
                    string(path.value()));
  }
  void enable(bool yes) {
    for (int i = 0; i < win.children(); i++) {
      auto w = win.child(i);
      if (w == &go || w == &info || w == &bar || w == &hint || w == &header ||
          w == &copyIP || w == &reveal || (w == &pass && sending))
        continue;
      if (yes)
        w->activate();
      else
        w->deactivate();
    }
    if (nets.size() < 2)
      local.deactivate();
  }
  void update() {
    if (!worker.joinable())
      return;
    bool done = job->done;
    auto status = job->readStatus();
    info.copy_label(status.c_str());
    U n = job->count, total = job->total;
    if (job->verifying) {
      double pct = total ? 100. * job->verified / total : 100.;
      char label[64];
      snprintf(label, sizeof label, "Verifying saved files   %.1f%%", pct);
      bar.value(pct);
      bar.copy_label(label);
    } else if (n && total) {
      if (!timing) {
        begin = Clock::now();
        timing = true;
      }
      double secs = max(.1,
                        chrono::duration<double>(Clock::now() - begin).count()),
             rate = n / secs;
      char s[150];
      snprintf(s, sizeof s,
               "%.1f%%    |    %.1f / %.1f MiB    |    %.1f MiB/s    |    %.0f "
               "s left",
               100. * n / total, n / 1048576., total / 1048576.,
               rate / 1048576., (total - n) / rate);
      bar.value(100. * n / total);
      bar.copy_label(s);
    }
    if (done) {
      worker.join();
      pass.value("");
      pass.type(FL_SECRET_INPUT);
      reveal.label("Show key");
      if (status.find("Saved") == 0 || status.find("Transfer complete") == 0) {
        bar.value(100);
        bar.label(sending ? "Complete" : job->verifyDisk ? "Integrity verified" : "Stream verified");
      } else
        bar.label("Stopped");
      enable(true);
      go.activate();
      go.label(sending ? "Start sharing" : "Download");
      win.redraw();
    }
  }
  static void tick(void *p) {
    ((App *)p)->update();
    Fl::repeat_timeout(.15, tick, p);
  }
  App() {
    win.end();
    for (int i = 0; i < win.children(); i++) {
      auto w = win.child(i);
      w->labelsize(13);
      w->labelcolor(fl_rgb_color(42, 46, 51));
      w->selection_color(fl_rgb_color(64, 120, 181));
      w->callback([](Fl_Widget *w, void *p) { ((App *)p)->action(w); }, this);
    }
    auto field = (Fl_Boxtype)(FL_FREE_BOXTYPE + 1);
    for (auto b : {&sendTab, &recvTab, &copyIP, &file, &dir, &reveal, &go}) {
      b->box(FL_FREE_BOXTYPE);
      b->down_box(field);
      b->color(fl_rgb_color(249, 249, 249), fl_rgb_color(217, 231, 246));
    }
    for (Fl_Input *i : {&addr, &path, (Fl_Input *)&pass}) {
      i->box(field);
      i->textsize(14);
    }
    local.box(field);
    local.color(FL_WHITE);
    local.textsize(13);
    for (auto n : nets)
      local.add(n.label().c_str());
    if (!nets.empty())
      local.value(0);
    header.box(FL_FLAT_BOX);
    header.color(fl_rgb_color(224, 228, 233));
    header.labelfont(FL_HELVETICA_BOLD);
    for (auto b : {&header, &info, &hint})
      b->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_CLIP);
    hint.labelsize(12);
    hint.labelcolor(fl_rgb_color(95, 102, 110));
    line.box(FL_FLAT_BOX);
    line.color(fl_rgb_color(188, 193, 199));
    bar.box(field);
    bar.color(FL_WHITE);
    bar.selection_color(fl_rgb_color(180, 212, 242));
    bar.maximum(100);
    bar.value(0);
    verify.value(1);
    mode(true);
    enable(true);
    win.show();
    Fl::add_timeout(.15, tick, this);
  }
  ~App() {
    Fl::remove_timeout(tick, this);
    if (worker.joinable()) {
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
