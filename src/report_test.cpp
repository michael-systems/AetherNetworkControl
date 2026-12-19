#include "core.h"
#include <iostream>
using Counts = map<S, Count>;
S dir, day = L"2026-12-15";
S date(int i) { return num(100 - i); }
Counts today = {{L"c:\\test\\A.exe", {125, 200, 40}}};
Counts load(S) { return {}; }
S readfile(S) { return L"event 01\nquote \" 02\n"; }
#include "report.h"
int main() {
  for (int days : {1, 7, 30})
    for (bool js : {true, false}) {
      S out = makeReport(days, js);
      if (js)
        std::wcout << out << std::endl;
      else if (out.find(L"| 125 | 200 | 40 |") == S::npos)
        return 1;
    }
}