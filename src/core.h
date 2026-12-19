#pragma once
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <atomic>
using namespace std;
inline atomic_bool russian{false};
inline const wchar_t *tr(const wchar_t *ru, const wchar_t *en) { return russian.load() ? ru : en; }
inline const wchar_t *homeUrl() { return tr(L"https://mickpro.net/ru/", L"https://mickpro.net/en/"); }
using S = wstring;
using U = uint64_t;
struct Count {
  U rx = 0, tx = 0, local = 0;
  U bytes() const { return rx + tx; }
  void add(const Count &c) {
    rx += c.rx;
    tx += c.tx;
    local += c.local;
  }
};
constexpr U limit = 500000000;
inline bool nearby(const unsigned char *p, bool v6) {
  if (v6) {
    static const unsigned char z[12] = {};
    if (!memcmp(p, z, 10) && p[10] == 255 && p[11] == 255)
      return nearby(p + 12, false);
    return !memcmp(p, z, 12) || (p[0] & 254) == 252 || p[0] == 255 || (p[0] == 254 && (p[1] & 192) == 128);
  }
  return p[0] == 127 || p[0] == 10 || !p[0] || (p[0] == 192 && p[1] == 168) ||
         (p[0] == 172 && (p[1] & 240) == 16) || (p[0] == 169 && p[1] == 254) || p[0] >= 224 ||
         (p[0] == 100 && (p[1] & 192) == 64);
}
struct Packet {
  uint32_t pid, size;
  bool v6, out;
  const unsigned char *peer;
};
inline bool parse(Packet &p, int op, const unsigned char *b, size_t n, bool isTcp) {
  if (op != 10 && op != 11 && op != 26 && op != 27)
    return false;
  p.v6 = op > 20;
  p.out = (op % 2 == 0);
  if (!b || n < (p.v6 ? 44 : 20))
    return false;
  memcpy(&p.pid, b, 4);
  memcpy(&p.size, b + 4, 4);
  // Classic kernel providers share the PID, size, daddr, saddr prefix.
  // TCP records use connection endpoints: daddr is remote in both directions.
  // For UDP the addresses follow the datagram, so Recv uses saddr.
  const bool useSource = !isTcp && !p.out;
  p.peer = b + 8 + (useSource ? (p.v6 ? 16 : 4) : 0);
  return true;
}
// Legacy helper for datagram-layout callers. ETW callers must pass the provider.
inline bool parse(Packet &p, int op, const unsigned char *b, size_t n) { return parse(p, op, b, n, false); }
S num(U x) { return to_wstring(x); }
S sizeText(U n) {
  if (n < 1000)
    return num(n) + tr(L" Б", L" B");
  wchar_t s[48];
  double x = n / 1000.;
  int i = 0;
  while (x >= 1000 && i < 3)
    x /= 1000, i++;
  swprintf(s, 48, L"%.1f", x);
  return S(s) + (i == 0   ? tr(L" КБ", L" KB")
                 : i == 1 ? tr(L" МБ", L" MB")
                 : i == 2 ? tr(L" ГБ", L" GB")
                          : tr(L" ТБ", L" TB"));
}
S json(const S &s) {
  S o = L"\"";
  for (auto c : s) {
    if (c == '"' || c == '\\')
      o += '\\';
    if (c == '\n')
      o += L"\\n";
    else if (c >= 32)
      o += c;
  }
  return o + L"\"";
}
S base(const S &s) { return s.substr(s.find_last_of(L"\\/") + 1); }
vector<S> split(const S &s, wchar_t ch) {
  vector<S> v;
  size_t a = 0, b;
  do {
    b = s.find(ch, a);
    v.push_back(s.substr(a, b - a));
    a = b + 1;
  } while (b != S::npos);
  return v;
}
inline bool spike(U bytes, U elapsed, U threshold) { return elapsed && bytes * 1000 >= threshold * elapsed; }
inline bool under(const S &s, const S &root) {
  return !root.empty() && s.size() > root.size() && s.compare(0, root.size(), root) == 0 &&
         s[root.size()] == '\\';
}
