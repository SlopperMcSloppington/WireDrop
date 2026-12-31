#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
target=${1:-linux}
umask 077
if (( EUID == 0 )); then echo "Build as an unprivileged user" >&2; exit 1; fi
case "$target" in linux|windows|cli) ;; *) exit 2 ;; esac
mkdir -m700 "build-$target" || { echo "Use a clean checkout"; exit 1; }
cd "build-$target"
mkdir mb
tar xjf ../vendor/mbedtls.tar.bz2 -C mb --no-same-owner --no-same-permissions --strip-components=1
flags=(-std=c++17 -Os -s -Imb/include)
tls=(mb/library/libmbed{tls,x509,crypto}.a)
if [[ $target == windows ]]; then
  w=x86_64-w64-mingw32
  mkdir fl
  tar xzf ../vendor/fltk.tar.gz -C fl --no-same-owner --no-same-permissions --strip-components=1
  (cd fl && ./configure --host=$w --disable-gl --disable-shared)
  make -C mb -j4 lib CC=$w-gcc AR=$w-ar CFLAGS="-Os -D_WIN32_WINNT=0x0601"
  make -C fl/src -j4 ../lib/libfltk.a
  make -C fl/zlib -j4
  flags+=(-static -Ifl/zlib)
  libs=(fl/lib/libfltk_z.a "${tls[@]}" -lntdll -lws2_32 -liphlpapi -lbcrypt -lcrypt32)
  $w-g++ "${flags[@]}" -municode ../cli.cpp "${libs[@]}" -o wiredrop-cli.exe
  $w-g++ "${flags[@]}" -DWIN32 -mwindows -Ifl ../main.cpp fl/lib/libfltk.a "${libs[@]}" -lole32 -luuid -lcomctl32 -lcomdlg32 -lgdi32 -lshell32 -o WireDrop.exe
else
  make -C mb -j4 lib CFLAGS=-Os
  flags+=(-static-libstdc++ -static-libgcc)
  libs=("${tls[@]}" -lz -pthread)
  g++ "${flags[@]}" ../cli.cpp "${libs[@]}" -o wiredrop-cli
  if [[ $target == linux ]]; then
    g++ "${flags[@]}" $(fltk-config --cxxflags) ../main.cpp $(fltk-config --ldstaticflags) "${libs[@]}" -o wiredrop
  fi
  for name in test resume; do
    g++ "${flags[@]}" "../$name.cpp" "${libs[@]}" -o "$name"
    root=$PWD
    (tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT; cd "$tmp"
     timeout 90 "$root/$name"
     if [[ $name == test ]]; then diff -r in out/WireDrop-*; fi)
  done
  bash ../test-cli.sh "$PWD/wiredrop-cli"
fi
