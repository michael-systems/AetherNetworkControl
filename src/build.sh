#!/bin/sh
set -e
Z=${ZIG:-zig}
"$Z" c++ -target x86_64-windows-gnu -std=c++17 -Os -fno-ident -s -municode -Wl,--subsystem,windows -DUNICODE -D_UNICODE -U_WIN32_WINNT -D_WIN32_WINNT=0x0A00 main.cpp app.rc -o AetherNetworkControl.exe -loleaut32 -lgdi32 -lgdiplus -lshell32 -liphlpapi -lws2_32 -ladvapi32 -lcomdlg32 -lole32 -luuid
