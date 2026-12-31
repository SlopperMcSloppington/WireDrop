// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <FL/x.H>
#ifdef _WIN32
#include <shellapi.h>
#else
#include <X11/Xatom.h>
#endif
struct Tray {
  Fl_Window &win;
  bool hidden = false;
#ifdef _WIN32
  NOTIFYICONDATAW icon{};
#else
  Window icon = 0, owner = 0;
#endif
  Tray(Fl_Window &w) : win(w) { Fl::add_system_handler(event, this); }
  ~Tray() {
    Fl::remove_system_handler(event);
    remove();
  }
  void remove() {
#ifdef _WIN32
    if (icon.hWnd)
      Shell_NotifyIconW(NIM_DELETE, &icon);
    icon.hWnd = nullptr;
#else
    if (icon)
      XDestroyWindow(fl_display, icon);
    icon = 0;
#endif
  }
  void restore() {
    if (!hidden)
      return;
    hidden = false;
#ifdef _WIN32
    ShowWindow(fl_xid(&win), SW_RESTORE);
    SetForegroundWindow(fl_xid(&win));
#else
    XMapRaised(fl_display, fl_xid(&win));
#endif
    remove();
  }
  static int event(void *raw, void *data) {
    auto &tray = *(Tray *)data;
#ifdef _WIN32
    auto e = (MSG *)raw;
    if (tray.hidden && e->message == WM_APP + 17 && e->lParam == WM_LBUTTONUP) {
      tray.restore();
      return 1;
    }
#else
    auto e = (XEvent *)raw;
    if (tray.icon && e->xany.window == tray.icon) {
      if (e->type == ButtonPress)
        tray.restore();
      else if (e->type == DestroyNotify) {
        tray.icon = 0;
        tray.restore();
      } else if (e->type == Expose) {
        auto gc = XCreateGC(fl_display, tray.icon, 0, nullptr);
        XSetForeground(fl_display, gc, WhitePixel(fl_display, fl_screen));
        XDrawString(fl_display, tray.icon, gc, 6, 15, "W", 1);
        XFreeGC(fl_display, gc);
      }
      return 1;
    }
#endif
    return 0;
  }
  bool minimize() {
    if (hidden)
      return true;
#ifdef _WIN32
    icon.cbSize = sizeof icon;
    icon.hWnd = fl_xid(&win);
    icon.uID = 1;
    icon.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    icon.uCallbackMessage = WM_APP + 17;
    icon.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512));
    lstrcpyW(icon.szTip, L"WireDrop - click to restore");
    if (!Shell_NotifyIconW(NIM_ADD, &icon))
      return false;
    hidden = true;
    ShowWindow(icon.hWnd, SW_HIDE);
#else
    auto atom = [](string n) {
      return XInternAtom(fl_display, n.c_str(), False);
    };
    owner = XGetSelectionOwner(
        fl_display, atom("_NET_SYSTEM_TRAY_S" + to_string(fl_screen)));
    if (!owner)
      return false;
    icon = XCreateSimpleWindow(fl_display, RootWindow(fl_display, fl_screen), 0,
                               0, 22, 22, 0, 0, 0x24578c);
    XStoreName(fl_display, icon, "WireDrop");
    XSelectInput(fl_display, icon,
                 ButtonPressMask | ExposureMask | StructureNotifyMask);
    unsigned long info[] = {0, 1};
    XChangeProperty(fl_display, icon, atom("_XEMBED_INFO"),
                    atom("_XEMBED_INFO"), 32, PropModeReplace,
                    (unsigned char *)info, 2);
    XEvent ev{};
    ev.xclient.type = ClientMessage;
    ev.xclient.window = owner;
    ev.xclient.message_type = atom("_NET_SYSTEM_TRAY_OPCODE");
    ev.xclient.format = 32;
    ev.xclient.data.l[2] = icon;
    if (!XSendEvent(fl_display, owner, False, NoEventMask, &ev)) {
      remove();
      return false;
    }
    hidden = true;
    XUnmapWindow(fl_display, fl_xid(&win));
    XFlush(fl_display);
#endif
    return true;
  }
};
