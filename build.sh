#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
target=${1:-linux}
umask 077
if (( EUID == 0 )); then echo "Build as an unprivileged user" >&2; exit 1; fi
case "$target" in linux|windows) ;; *) exit 2 ;; esac
mkdir -m700 "build-$target" || { echo "Use a clean checkout"; exit 1; }
mkdir "build-$target"/{fl,mb}
cd "build-$target"
tar xzf ../vendor/fltk.tar.gz -C fl --no-same-owner --no-same-permissions --strip-components=1
tar xjf ../vendor/mbedtls.tar.bz2 -C mb --no-same-owner --no-same-permissions --strip-components=1
if [[ $target == windows ]]; then
 w=x86_64-w64-mingw32
 (cd fl && ./configure --host=$w --disable-gl --disable-shared)
 make -C mb -j4 lib CC=$w-gcc AR=$w-ar CFLAGS="-Os -D_WIN32_WINNT=0x0601"
 make -C fl/src -j4 ../lib/libfltk.a
 $w-g++ -std=c++17 -Os -s -static -DWIN32 -mwindows -Ifl -Imb/include ../main.cpp fl/lib/libfltk.a mb/library/libmbed{tls,x509,crypto}.a -lntdll -lws2_32 -liphlpapi -lbcrypt -lcrypt32 -lole32 -luuid -lcomctl32 -lcomdlg32 -lgdi32 -lshell32 -o WireDrop.exe
else
 make -C mb -j4 lib CFLAGS=-Os
 g++ -std=c++17 -Os -s -static-libstdc++ -static-libgcc -Imb/include $(fltk-config --cxxflags) ../main.cpp $(fltk-config --ldstaticflags) mb/library/libmbed{tls,x509,crypto}.a -pthread -o wiredrop
 g++ -std=c++17 -O2 -Imb/include ../test.cpp mb/library/libmbed{tls,x509,crypto}.a -pthread -o test
 testbin=$PWD/test
 (cd "$(mktemp -d)" && "$testbin" && diff -r in out)
fi
