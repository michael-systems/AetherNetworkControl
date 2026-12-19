#include "core.h"
#include <cassert>
#include <iostream>
// Synthetic classic kernel event prefixes. daddr precedes saddr on the wire.
static void trafficMatrix() {
  const unsigned char private4[] = {192, 168, 1, 5}, public4[] = {1, 1, 1, 1};
  const unsigned char tun4[] = {172, 19, 0, 1}, nas4[] = {192, 168, 1, 1};
  const unsigned char local6[] = {0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  const unsigned char public6[] = {0x26, 6, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
  const unsigned char nas6[] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  for (bool v6 : {false, true})
    for (bool tcp : {false, true}) {
      const int width = v6 ? 16 : 4;
      const int n = 12 + 2 * width;
      Count totals{};
      for (bool tx : {false, true})
        for (bool lan : {false, true}) {
          unsigned char raw[64] = {};
          raw[0] = 0x34;
          raw[1] = 0x12;
          raw[4] = 0xdc;
          raw[5] = 5; // 1500 bytes
          const auto remote = v6 ? (lan ? nas6 : public6) : (lan ? nas4 : public4);
          const auto local = v6 ? local6 : (lan ? private4 : tun4);
          if (tcp || tx) {
            memcpy(raw + 8, remote, width);
            memcpy(raw + 8 + width, local, width);
          } else {
            memcpy(raw + 8, local, width);
            memcpy(raw + 8 + width, remote, width);
          }
          const int op = (v6 ? 26 : 10) + (tx ? 0 : 1);
          Packet p{};
          assert(parse(p, op, raw, n, tcp));
          assert(p.pid == 0x1234 && p.size == 1500 && p.out == tx && p.v6 == v6);
          assert(!memcmp(p.peer, remote, width));
          assert(nearby(p.peer, p.v6) == lan);
          if (nearby(p.peer, p.v6))
            totals.local += p.size;
          else
            (p.out ? totals.tx : totals.rx) += p.size;
          for (int i = 0; i < n; i++)
            assert(!parse(p, op, raw, i, tcp));
          assert(!parse(p, op, nullptr, n, tcp));
        }
      assert(totals.local == 3000 && totals.rx == 1500 && totals.tx == 1500);
    }
}

int main() {
  trafficMatrix();
  unsigned char a[44] = {};
  a[0] = 42;
  a[4] = 1;
  a[5] = 2;
  a[8] = 8;
  a[12] = 192;
  a[13] = 168;
  Packet p{};
  assert(parse(p, 10, a, 20) && p.pid == 42 && p.size == 513 && p.out && !p.v6 && !nearby(p.peer, false));
  assert(parse(p, 11, a, 20) && !p.out && nearby(p.peer, false));
  assert(!parse(p, 11, a, 19) && !parse(p, 12, a, 44));
  a[8] = 0x20;
  a[24] = 0xfd;
  assert(parse(p, 26, a, 44) && p.v6 && p.out && !nearby(p.peer, true));
  assert(parse(p, 27, a, 44) && !p.out && nearby(p.peer, true));
  for (bool tcp : {false, true})
    for (int i = 0; i < 256; i++)
      for (size_t n = 0; n <= 44; n++)
        if (parse(p, i, a, n, tcp))
          assert(p.peer + (p.v6 ? 16 : 4) <= a + n);
  unsigned char b[16] = {};
  b[10] = b[11] = 255;
  b[12] = 10;
  assert(nearby(b, true));
  b[12] = 8;
  assert(!nearby(b, true));
  b[0] = 172;
  b[1] = 31;
  assert(nearby(b, false));
  b[1] = 32;
  assert(!nearby(b, false));
  Count c{200000000, 100000000, 600000000};
  c.add({100000000, 100000000, 10});
  assert(c.bytes() == limit);
  assert(spike(1000000, 1000, 1000000) && !spike(1000000, 1001, 1000000) && !spike(0, 0, 1000000));
  assert(under(L"c:\\windows\\system32", L"c:\\windows") && !under(L"c:\\windows.old", L"c:\\windows"));
  assert(base(L"c:\\б\\app.exe") == L"app.exe");
  assert(json(L"a\\\"b\n") == L"\"a\\\\\\\"b\\n\"");
  assert(split(L"a\tb\tc", '\t').size() == 3);
  assert(sizeText(500000000) == L"500.0 MB");
  assert(S(homeUrl()) == L"https://mickpro.net/en/");
  russian = true;
  assert(S(homeUrl()) == L"https://mickpro.net/ru/");
  assert(sizeText(500000000) == L"500.0 МБ");
  std::cout << "Core OK\n";
}
