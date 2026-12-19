#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windowsx.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <evntrace.h>
#include <evntcons.h>
#include <shellapi.h>
#include <shlobj.h>
#include <netfw.h>
#include <commdlg.h>
#include <gdiplus.h>
#include <ctime>
#include <atomic>
#include <set>
#include "core.h"
HWND win;
S title = L"Aether Network Control", dir, ini, day, windir, programdata;
S lower(S s) {
  if (s.size())
    CharLowerBuffW(&s[0], s.size());
  return s;
}
S date(int ago = 0, bool clock = false) {
  time_t t = time(0);
  tm a = *localtime(&t);
  a.tm_mday -= ago;
  a.tm_isdst = -1;
  mktime(&a);
  wchar_t s[48];
  wcsftime(s, 48, clock ? L"%Y-%m-%d %H:%M:%S" : L"%Y-%m-%d", &a);
  return s;
}
S get(S k, S def = L"") {
  wchar_t s[2048];
  GetPrivateProfileStringW(L"ANC", k.c_str(), def.c_str(), s, 2048, ini.c_str());
  return s;
}
void msg(S s) { MessageBoxW(win, s.c_str(), title.c_str(), MB_OK | MB_ICONINFORMATION); }
bool ask(S s) {
  return MessageBoxW(win, s.c_str(), title.c_str(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}
bool put(S k, S v) {
  if (WritePrivateProfileStringW(L"ANC", k.c_str(), v.c_str(), ini.c_str()))
    return true;
  msg(tr(L"Не удалось сохранить настройку.", L"Could not save this setting."));
  return false;
}
S readfile(S path) {
  FILE *f = _wfopen(path.c_str(), L"rb");
  if (!f)
    return {};
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  rewind(f);
  if (n <= 0 || n > 16000000) {
    fclose(f);
    return {};
  }
  string b(n, 0);
  n = fread(&b[0], 1, n, f);
  fclose(f);
  S s(n, 0);
  if (n)
    s.resize(MultiByteToWideChar(CP_UTF8, 0, b.data(), n, &s[0], n));
  return s;
}
bool writefile(S path, const S &s, bool append = false) {
  string b(s.size() * 4 + 1, 0);
  int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), &b[0], b.size(), 0, 0);
  S tmp = append ? path : path + L".part";
  FILE *f = _wfopen(tmp.c_str(), append ? L"ab" : L"wb");
  if (!f)
    return false;
  bool ok = fwrite(b.data(), 1, n, f) == size_t(n);
  if (fclose(f))
    ok = false;
  return ok &&
         (append || MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH));
}
U integer(S s) { return wcstoull(s.c_str(), 0, 10); }
bool ioerr = false;
void record(S s) {
  S p = dir + date() + L".log";
  WIN32_FILE_ATTRIBUTE_DATA a{};
  if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &a) && a.nFileSizeLow > 3000000) {
    ioerr = true;
    return;
  }
  if (!writefile(p, date(0, true) + L"  " + s + L"\n", true))
    ioerr = true;
}
bool systemApp(const S &s) {
  return under(s, windir) || under(s, programdata + L"\\microsoft\\windows defender") || s == L"system";
}
using Counts = map<S, Count>;
Counts today;
U previous = 0;
Counts load(S d) {
  Counts m;
  for (auto &line : split(readfile(dir + d + L".tsv"), '\n')) {
    auto f = split(line, '\t');
    if (f.size() == 4)
      m[f[0]] = {integer(f[1]), integer(f[2]), integer(f[3])};
  }
  return m;
}
U osTotal(const Counts &m) {
  U x = 0;
  for (auto &a : m)
    if (systemApp(a.first))
      x += a.second.bytes();
  return x;
}
void save() {
  S s;
  for (auto &a : today) {
    auto &v = a.second;
    s += a.first + L"\t" + num(v.rx) + L"\t" + num(v.tx) + L"\t" + num(v.local) + L"\n";
  }
  if (!writefile(dir + day + L".tsv", s))
    ioerr = true;
}
void startday() {
  day = date();
  today = load(day);
  previous = 0;
  for (int i = 1; i < 31 && date(i).substr(0, 7) == day.substr(0, 7); i++)
    previous += osTotal(load(date(i)));
  WIN32_FIND_DATAW f{};
  HANDLE h = FindFirstFileW((dir + L"????"
                                   L"-??"
                                   L"-??.*")
                                .c_str(),
                            &f);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      S n = f.cFileName;
      if (n.size() == 14 && n.substr(0, 10) < date(34) && (n.substr(10) == L".tsv" || n.substr(10) == L".log"))
        DeleteFileW((dir + n).c_str());
    } while (FindNextFileW(h, &f));
    FindClose(h);
  }
}
struct Sample : Count {
  unsigned char addr[16]{};
  bool six = false, tcp = false;
};
map<DWORD, Sample> pending;
SRWLOCK lock1 = SRWLOCK_INIT;
atomic<DWORD> errorETW{ERROR_IO_PENDING}, lost{0};
TRACEHANDLE session = 0, consumer = INVALID_PROCESSTRACE_HANDLE;
struct Props {
  EVENT_TRACE_PROPERTIES p;
  wchar_t name[1024];
} prop{};
const wchar_t *logger = L"Aether.Network.v01";
const GUID tcp = {0x9a280ac0, 0xc8e0, 0x11d1, {0x84, 0xe2, 0, 0xc0, 0x4f, 0xb9, 0x98, 0xa2}};
const GUID udp = {0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 5, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};
void WINAPI event(PEVENT_RECORD e) {
  auto &h = e->EventHeader;
  bool isTcp = IsEqualGUID(h.ProviderId, tcp);
  if (!isTcp && !IsEqualGUID(h.ProviderId, udp))
    return;
  Packet p;
  if (h.EventDescriptor.Version < 1 ||
      !parse(p, h.EventDescriptor.Opcode, (unsigned char *)e->UserData, e->UserDataLength, isTcp))
    return;
  bool lan = nearby(p.peer, p.v6);
  AcquireSRWLockExclusive(&lock1);
  auto &v = pending[p.pid];
  if (lan)
    v.local += p.size;
  else
    (p.out ? v.tx : v.rx) += p.size;
  memcpy(v.addr, p.peer, p.v6 ? 16 : 4);
  v.six = p.v6;
  v.tcp = isTcp;
  ReleaseSRWLockExclusive(&lock1);
}
DWORD WINAPI consume(void *) {
  auto c = consumer;
  DWORD r = ProcessTrace(&c, 1, 0, 0);
  errorETW = r ? r : ERROR_CANCELLED;
  return 0;
}
void trace() {
  auto &p = prop.p;
  p.Wnode.BufferSize = sizeof(prop);
  p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  p.Wnode.ClientContext = 1;
  p.Wnode.Guid = {0x7bbaeb48, 0x54f1, 0x459e, {0x8c, 0x7d, 0x92, 0x77, 0x20, 0xcc, 0x92, 0xb1}};
  p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
  p.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
  p.LoggerNameOffset = sizeof(p);
  p.FlushTimer = 1;
  p.BufferSize = 64;
  DWORD r = StartTraceW(&session, logger, &p);
  if (r == ERROR_ALREADY_EXISTS) {
    Props stale{};
    stale.p.Wnode.BufferSize = sizeof(stale);
    stale.p.LoggerNameOffset = sizeof(stale.p);
    if (!ControlTraceW(0, logger, &stale.p, EVENT_TRACE_CONTROL_QUERY) &&
        IsEqualGUID(stale.p.Wnode.Guid, p.Wnode.Guid) &&
        ask(tr(L"Найдена активная сессия Aether. Перезапустить сбор Aether? Убедись, что в других сеансах "
               L"Windows программа закрыта.",
               L"An Aether session already exists. Restart capture? First close Aether in any other Windows "
               L"sessions."))) {
      ControlTraceW(0, logger, &stale.p, EVENT_TRACE_CONTROL_STOP);
      r = StartTraceW(&session, logger, &p);
    }
  }
  if (r) {
    session = 0;
    errorETW = r;
    return;
  }
  EVENT_TRACE_LOGFILEW log{};
  log.LoggerName = const_cast<wchar_t *>(logger);
  log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
  log.EventRecordCallback = event;
  consumer = OpenTraceW(&log);
  if (consumer == INVALID_PROCESSTRACE_HANDLE) {
    errorETW = GetLastError();
    return;
  }
  errorETW = 0;
  HANDLE t = CreateThread(0, 0, consume, 0, 0, 0);
  if (t)
    CloseHandle(t);
  else
    errorETW = GetLastError();
}
S pathFor(DWORD id) {
  if (id == 4)
    return L"system";
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
  wchar_t b[2048];
  DWORD n = 2048;
  bool ok = h && QueryFullProcessImageNameW(h, 0, b, &n);
  if (h)
    CloseHandle(h);
  return ok ? lower(b) : tr(L"[не определено]", L"[unknown]");
}
struct Probe {
  S name, addr, info;
  int ms = -2;
  unsigned count = 0, fail = 0;
};
vector<Probe> probes;
#include "targets.h"
bool editing = false, startHidden = false;
unsigned interval = 60;

atomic<bool> checking{false};
U lastCheck = 0;
int echo(S ip) {
  HANDLE h = IcmpCreateFile();
  if (h == INVALID_HANDLE_VALUE)
    return -1;
  char data[8] = "Aether";
  alignas(8) char out[128] = {};
  DWORD n = IcmpSendEcho(h, inet_addr(string(ip.begin(), ip.end()).c_str()), data, 6, 0, out, sizeof out, 850);
  IcmpCloseHandle(h);
  auto p = (ICMP_ECHO_REPLY *)out;
  return n && p->Status == 0 ? p->RoundTripTime : -1;
}
int dns(S ip, S &note) {
  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET)
    return -1;
  DWORD timeout = 1300;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof timeout);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(53);
  InetPtonW(AF_INET, ip.c_str(), &a.sin_addr);
  unsigned char q[] = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'y', 'a', 2, 'r', 'u', 0, 0, 1, 0, 1}, b[2048];
  U t = GetTickCount64();
  q[0] = t;
  q[1] = t >> 8;
  int ms = -1;
  if (!connect(s, (sockaddr *)&a, sizeof a) && send(s, (char *)q, sizeof q, 0) == sizeof q) {
    int n = recv(s, (char *)b, sizeof b, 0);
    if (n >= 12 && b[0] == q[0] && b[1] == q[1] && (b[2] & 128)) {
      int rc = b[3] & 15;
      if (!rc && (b[6] || b[7]))
        ms = GetTickCount64() - t;
      else
        note = rc == 2 ? L"SERVFAIL" : rc ? L"RCODE " + num(rc) : tr(L"Нет записей", L"No records");
    }
  }
  closesocket(s);
  return ms;
}
DWORD WINAPI check(void *arg) {
  auto v = (vector<Probe> *)arg;
  for (size_t i = 0; i < v->size(); i++) {
    auto &p = (*v)[i];
    p.info = L"";
    if (p.addr.empty())
      continue;
    p.ms = i < 3 ? echo(p.addr) : dns(p.addr, p.info);
    p.count++;
    if (p.ms < 0) {
      p.fail++;
      if (p.info.empty())
        p.info = tr(L"Нет ответа", L"No reply");
    } else
      p.info = num(p.ms) + tr(L" мс", L" ms");
  }
  if (!PostMessageW(win, WM_APP + 2, 0, (LPARAM)v))
    delete v;
  return 0;
}
void runcheck() {
  if (checking.exchange(true))
    return;
  lastCheck = GetTickCount64();
  auto v = new vector<Probe>(probes);
  HANDLE h = CreateThread(0, 0, check, v, 0, 0);
  if (h)
    CloseHandle(h);
  else {
    delete v;
    checking = false;
  }
}
struct B {
  BSTR b;
  B(S s) : b(SysAllocString(s.c_str())) {}
  ~B() { SysFreeString(b); }
  operator BSTR() { return b; }
};
INetFwRules *fw = nullptr;
const S prefix = L"Aether NC | ";
vector<S> rules;
void refresh() {
  rules.clear();
  if (!fw)
    return;
  IUnknown *u = nullptr;
  IEnumVARIANT *it = nullptr;
  if (FAILED(fw->get__NewEnum(&u)) || !u)
    return;
  u->QueryInterface(IID_IEnumVARIANT, (void **)&it);
  u->Release();
  if (!it)
    return;
  VARIANT v;
  VariantInit(&v);
  while (it->Next(1, &v, 0) == S_OK) {
    INetFwRule *r = nullptr;
    if (v.vt == VT_DISPATCH && v.pdispVal &&
        SUCCEEDED(v.pdispVal->QueryInterface(__uuidof(INetFwRule), (void **)&r))) {
      BSTR n = nullptr;
      if (SUCCEEDED(r->get_Name(&n)) && n) {
        S s = n;
        NET_FW_RULE_DIRECTION direction{};
        NET_FW_ACTION action{};
        if (s.find(prefix) == 0 && SUCCEEDED(r->get_Direction(&direction)) &&
            direction == NET_FW_RULE_DIR_OUT && SUCCEEDED(r->get_Action(&action)) &&
            action == NET_FW_ACTION_BLOCK)
          rules.push_back(s.substr(prefix.size()));
        SysFreeString(n);
      }
      r->Release();
    }
    VariantClear(&v);
  }
  it->Release();
  sort(rules.begin(), rules.end());
}
bool blocked(S s) { return find(rules.begin(), rules.end(), s) != rules.end(); }
bool change(S target, bool add, bool automatic = false) {
  if (!fw)
    return false;
  S name = prefix + target;
  if (name.size() > 245) {
    msg(tr(L"Слишком длинное имя правила.", L"Rule name too long."));
    return false;
  }
  bool svc = target.find(L"svc:") == 0;
  if (add && !svc &&
      (target.find(L":\\") != 1 || base(target) == L"svchost.exe" || target.find(L'%') != S::npos)) {
    msg(tr(L"Выбери отдельный EXE или службу. Общий svchost.exe защищён.",
           L"Choose an individual EXE or service. Shared svchost.exe is protected."));
    return false;
  }
  if (!automatic && !ask((add ? S(tr(L"Запретить исходящие подключения во всех сетях, включая локальную? "
                                     L"Правило останется после закрытия программы.\n\n",
                                     L"Block outbound connections on all networks, including LAN? This rule "
                                     L"stays in effect after exit.\n\n"))
                              : S(tr(L"Удалить правило Aether?\n\n", L"Remove this Aether rule?\n\n"))) +
                         target))
    return false;
  HRESULT hr = E_FAIL;
  if (!add)
    hr = fw->Remove(B(name));
  else {
    INetFwRule *r = nullptr;
    hr = CoCreateInstance(__uuidof(NetFwRule), 0, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), (void **)&r);
    if (r) {
      if (SUCCEEDED(hr))
        hr = r->put_Name(B(name));
      if (SUCCEEDED(hr))
        hr = svc ? r->put_ServiceName(B(target.substr(4))) : r->put_ApplicationName(B(target));
      if (SUCCEEDED(hr))
        hr = r->put_Direction(NET_FW_RULE_DIR_OUT);
      if (SUCCEEDED(hr))
        hr = r->put_Action(NET_FW_ACTION_BLOCK);
      if (SUCCEEDED(hr))
        hr = r->put_Profiles(NET_FW_PROFILE2_ALL);
      if (SUCCEEDED(hr))
        hr = r->put_Enabled(VARIANT_TRUE);
      if (SUCCEEDED(hr))
        hr = fw->Add(r);
      r->Release();
    }
  }
  refresh();
  bool ok = SUCCEEDED(hr) && blocked(target) == add;
  record((ok ? (add ? S(L"BLOCK ") : S(L"RESTORE ")) : S(L"ERROR ")) + target);
  if (!ok && !automatic)
    msg(tr(L"Не удалось подтвердить правило. Код ", L"Could not verify rule. Code ") + num((DWORD)hr));
  return ok;
}
void pick() {
  wchar_t f[1024] = {};
  OPENFILENAMEW o{};
  o.lStructSize = sizeof o;
  o.hwndOwner = win;
  o.lpstrFilter = tr(L"Приложения\0*.exe\0", L"Applications\0*.exe\0");
  o.lpstrFile = f;
  o.nMaxFile = 1024;
  o.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
  if (GetOpenFileNameW(&o)) {
    S s = lower(f);
    change(s, !blocked(s));
  }
}
#include "report.h"
void report(int days, bool js) {
  save();
  wchar_t file[1024];
  S fn = L"Aether-" + date() + L"-" + num(days) + (js ? L".json" : L".md");
  wcscpy(file, fn.c_str());
  OPENFILENAMEW o{};
  o.lStructSize = sizeof o;
  o.hwndOwner = win;
  o.lpstrFilter = js ? L"JSON\0*.json\0" : L"Markdown\0*.md\0";
  o.lpstrFile = file;
  o.nMaxFile = 1024;
  o.lpstrDefExt = js ? L"json" : L"md";
  o.Flags = OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
  if (!GetSaveFileNameW(&o))
    return;
  S out = makeReport(days, js);
  if (!writefile(file, out))
    msg(tr(L"Ошибка записи отчёта.", L"Could not write the report."));
}
NOTIFYICONDATAW tray{};
bool alerts = true, autoLimit = false, monitor = true;
U threshold = 1000000, spent = 0, lastPop = 0, lastTick = 0;
S recent, selected;
map<S, U> rates, notified;
map<S, S> peer;
set<S> quiet;
U down = 0, up = 0, history[100] = {};
void notify(S s, bool force = false) {
  recent = s;
  if (!alerts || (!force && lastPop && GetTickCount64() - lastPop < 30000))
    return;
  lastPop = GetTickCount64();
  auto n = tray;
  n.uFlags = NIF_INFO;
  n.dwInfoFlags = NIIF_INFO;
  wcscpy(n.szInfoTitle, L"Aether Network Control");
  wcsncpy(n.szInfo, s.c_str(), 255);
  Shell_NotifyIconW(NIM_MODIFY, &n);
}
vector<S> services = {L"svc:wuauserv", L"svc:DoSvc", L"svc:BITS", L"svc:DiagTrack"};
void budget() {
  spent = previous + osTotal(today);
  S month = day.substr(0, 7);
  if (spent >= limit && get(L"notice") != month) {
    put(L"notice", month);
    record(L"500 MB Windows");
    notify(tr(L"Windows достигла 500 МБ за месяц", L"Windows reached 500 MB this month"), true);
  }
  if (autoLimit && spent >= limit && get(L"applied") != month) {
    bool ok = true;
    for (int j = 0; j < 2; j++)
      if (!blocked(services[j]) && !change(services[j], true, true))
        ok = false;
    if (ok)
      put(L"applied", month);
    else {
      autoLimit = false;
      put(L"auto", L"0");
    }
    notify(
        ok ? tr(L"Созданы правила Windows Update и DoSvc. Снять вручную.",
                L"Windows Update and DoSvc rules added. Remove them manually.")
           : tr(L"Ошибка правил. Автоматика выключена.", L"Firewall rule error. Automatic blocking disabled."),
        true);
  }
}
// Retain the five busiest external processes per minute, without packet content.
Counts minuteData;
void snapshot() {
  vector<pair<S, Count>> v(minuteData.begin(), minuteData.end());
  sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.second.bytes() > b.second.bytes(); });
  minuteData.clear();
  for (int i = 0; i < 5 && i < int(v.size()); i++) {
    auto &s = v[i].first;
    auto &c = v[i].second;
    if (c.bytes())
      record(L"TOP " + base(s) + L" rx=" + num(c.rx) + L" tx=" + num(c.tx) + L" last=" + peer[s]);
  }
}
void tick() {
  U now = GetTickCount64(), dt = max<U>(1, now - lastTick);
  lastTick = now;
  static int ticks = 0;
  if (date() != day) {
    snapshot();
    save();
    startday();
    peer.clear();
    notified.clear();
  }
  map<DWORD, Sample> batch;
  AcquireSRWLockExclusive(&lock1);
  batch.swap(pending);
  ReleaseSRWLockExclusive(&lock1);
  rates.clear();
  down = up = 0;
  S loud;
  U peak = 0;
  for (auto &a : batch) {
    auto &v = a.second;
    S s = pathFor(a.first);
    if (today.size() >= 4096 && !today.count(s))
      s = tr(L"[прочие]", L"[other]");
    today[s].add(v);
    minuteData[s].add(v);
    rates[s] += v.bytes();
    down += v.rx;
    up += v.tx;
    wchar_t ip[64] = {};
    InetNtopW(v.six ? AF_INET6 : AF_INET, v.addr, ip, 64);
    peer[s] = (v.tcp ? S(L"TCP ") : S(L"UDP ")) + ip;
  }
  for (auto &a : rates) {
    U n = a.second;
    a.second = n * 1000 / dt;
    if (!quiet.count(a.first) && spike(n, dt, threshold) &&
        (!notified[a.first] || now - notified[a.first] >= 300000)) {
      notified[a.first] = now;
      record(tr(L"Всплеск ", L"Spike ") + a.first + L" " + sizeText(a.second) + tr(L"/с", L"/s"));
      if (a.second > peak) {
        peak = a.second;
        loud = base(a.first);
      }
    }
  }
  if (peak)
    notify(loud + L"   " + sizeText(peak) + tr(L"/с", L"/s"));
  down = down * 1000 / dt;
  up = up * 1000 / dt;
  memmove(history, history + 1, 99 * sizeof(U));
  history[99] = down + up;
  if (++ticks % 15 == 0) {
    save();
    if (session) {
      Props q{};
      q.p.Wnode.BufferSize = sizeof q;
      q.p.LoggerNameOffset = sizeof(q.p);
      if (!ControlTraceW(session, 0, &q.p, EVENT_TRACE_CONTROL_QUERY))
        lost = q.p.EventsLost + q.p.RealTimeBuffersLost;
    }
  }
  budget();
  if (ticks % 60 == 0)
    snapshot();
  if (monitor && !editing && now - lastCheck >= U(interval) * 1000)
    runcheck();
  S tip = L"Aether  ↓ " + sizeText(down) + tr(L"/с   ↑ ", L"/s   ↑ ") + sizeText(up) + tr(L"/с", L"/s");
  if (errorETW)
    tip = L"Aether • ETW " + num(errorETW);
  wcsncpy(tray.szTip, tip.c_str(), 127);
  Shell_NotifyIconW(NIM_MODIFY, &tray);
  if (IsWindowVisible(win))
    InvalidateRect(win, 0, FALSE);
}
#include "ui.h"
HDC dc;
Gdiplus::Image *dial;
IStream *stream;
void box(int x, int y, int w, int h, COLORREF c) {
  RECT r{x, y, x + w, y + h};
  SetDCBrushColor(dc, c);
  FillRect(dc, &r, (HBRUSH)GetStockObject(DC_BRUSH));
}
void line(int x, int y, int a, int b, COLORREF c, int z = 1) {
  HPEN p = CreatePen(PS_SOLID, z, c);
  auto old = SelectObject(dc, p);
  MoveToEx(dc, x, y, 0);
  LineTo(dc, a, b);
  SelectObject(dc, old);
  DeleteObject(p);
}
void label(int x, int y, int w, int h, S s, int z = 15, COLORREF c = milk, int align = 0, bool serif = false) {
  HFONT f = CreateFontW(-z, 0, 0, 0,
                        s == L"Michael Systems" ? 400
                        : serif                 ? 600
                                                : 400,
                        s == L"Michael Systems", 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0,
                        serif ? L"Georgia" : L"Segoe UI");
  auto old = SelectObject(dc, f);
  SetTextColor(dc, c);
  RECT r{x, y, x + w, y + h};
  DrawTextW(dc, s.c_str(), -1, &r, DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX | align);
  SelectObject(dc, old);
  DeleteObject(f);
}
void gauge() {
  Gdiplus::Graphics g(dc);
  g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
  if (dial)
    g.DrawImage(dial, 33, 125, 270, 270);
  double a = (155 + 230 * min(1., double(spent) / limit)) * 3.14159265 / 180;
  Gdiplus::Pen p(Gdiplus::Color(145, 49, 21), 4);
  g.DrawLine(&p, 168, 260, int(168 + 93 * cos(a)), int(260 + 93 * sin(a)));
  Gdiplus::SolidBrush b(Gdiplus::Color(83, 49, 23)), c(Gdiplus::Color(207, 151, 72));
  g.FillEllipse(&b, 156, 248, 24, 24);
  g.FillEllipse(&c, 159, 251, 18, 18);
  g.FillEllipse(&b, 164, 256, 8, 8);
}
void drawIcon() {
  DrawIconEx(dc, 24, 15,
             (HICON)LoadImageW(GetModuleHandleW(0), MAKEINTRESOURCEW(2), IMAGE_ICON, 48, 48, LR_SHARED), 48, 48,
             0, 0, DI_NORMAL);
}
#include "views.h"
void storeQuiet() {
  S q;
  for (auto &s : quiet)
    q += s + L"\n";
  if (!writefile(dir + L"quiet.txt", q))
    ioerr = true;
}
void visible() {
  ShowWindow(win, SW_RESTORE);
  ShowWindow(win, SW_SHOW);
  SetForegroundWindow(win);
  InvalidateRect(win, 0, FALSE);
}
void action(int id, S path = {}) {
  if (id >= 1 && id <= 5) {
    tab = id - 1;
    if (tab == 3)
      refresh();
  }
  if (id == 70) {
    if ((INT_PTR)ShellExecuteW(win, L"open", homeUrl(), nullptr, nullptr, SW_SHOWNORMAL) <= 32)
      msg(S(tr(L"Не удалось открыть сайт.\n", L"Could not open the website.\n")) + homeUrl());
  }
  if (id == 71 && put(L"Language", russian ? L"en" : L"ru")) {
    russian = !russian;
    recent = tr(L"Ожидание данных", L"Waiting for data");
    for (auto &p : probes) {
      if (p.info == L"No reply" || p.info == L"Нет ответа")
        p.info = tr(L"Нет ответа", L"No reply");
      if (p.info == L"No records" || p.info == L"Нет записей")
        p.info = tr(L"Нет записей", L"No records");
    }
  }
  if (id == 72 && put(L"startHidden", num(!startHidden)))
    startHidden = !startHidden;
  if (id == 73) {
    unsigned next = interval == 30 ? 60 : interval == 60 ? 120 : interval == 120 ? 300 : 30;
    if (put(L"seconds", num(next)))
      interval = next;
  }
  if (id == 74) {
    if (checking) {
      msg(tr(L"Дождись окончания проверки.", L"Please wait for the active check to finish."));
      return;
    }
    editing = true;
    auto result = DialogBoxParamW(GetModuleHandleW(0), MAKEINTRESOURCEW(4), win, editTargets, 0);
    editing = false;
    if (result == 1) {
      setupTargets();
      if (monitor)
        runcheck();
    }
    if (result < 0)
      msg(tr(L"Ошибка окна настроек", L"Settings dialog failed"));
  }
  if (id == 75) {
    S list;
    for (auto &q : quiet)
      list += q + L"\n";
    msg(list.empty() ? S(tr(L"Исключений нет", L"No muted applications")) : list);
  }
  if (id >= 100)
    selected = path;
  if (id == 10 && !editing)
    runcheck();
  if (id == 11 && put(L"monitor", num(!monitor))) {
    monitor = !monitor;
    if (monitor)
      runcheck();
  }
  if (id == 20 && page)
    page--;
  if (id == 21)
    page++;
  if (id == 22)
    byRate = !byRate, page = 0;
  if (id >= 23 && id <= 25 && selected.empty()) {
    msg(tr(L"Сначала выбери процесс.", L"Select a process first."));
    return;
  }
  if (id == 23) {
    if (quiet.count(selected))
      quiet.erase(selected);
    else
      quiet.insert(selected);
    storeQuiet();
  }
  if (id == 25)
    msg(selected + tr(L"\n\nПоследний адрес   ", L"\n\nLast address   ") + peer[selected] +
        tr(L"\n\nВнешний приём   ", L"\n\nExternal RX   ") + sizeText(today[selected].rx) +
        tr(L"\nОтправка   ", L"\nSent   ") + sizeText(today[selected].tx) +
        tr(L"\nЛокальные адреса   ", L"\nLocal traffic   ") + sizeText(today[selected].local));
  if ((id == 24 || (id >= 30 && id <= 35) || (id >= 40 && id <= 43) || id == 48) && !fw) {
    msg(tr(L"Windows Firewall недоступен.", L"Windows Firewall unavailable."));
    return;
  }
  if (id == 24)
    change(selected, !blocked(selected));
  if (id >= 30 && id <= 33) {
    auto s = services[id - 30];
    change(s, !blocked(s));
  }
  if (id == 34)
    pick();
  if (id == 35) {
    if (!autoLimit &&
        !ask(tr(
            L"При достижении 500 МБ Windows создать постоянные исходящие запреты для wuauserv и DoSvc? Это "
            L"может задержать исправления безопасности и обновления Store.\n\nСчётчик приблизительный. Другие "
            L"службы продолжат работу. Запреты снимаются вручную, даже в новом месяце. Если порог уже "
            L"достигнут, правила появятся сейчас.",
            L"Create persistent outbound rules for wuauserv and DoSvc when Windows reaches 500 MB? This may "
            L"delay security patches and Store updates.\n\nUsage is estimated. Other services keep running. "
            L"Remove rules manually, even in a new month. If already over budget, rules will be added now.")))
      return;
    if (!put(L"auto", num(!autoLimit)))
      return;
    autoLimit = !autoLimit;
    if (autoLimit)
      put(L"applied", L"");
    budget();
  }
  if (id == 36) {
    threshold = threshold == 250000    ? 1000000
                : threshold == 1000000 ? 5000000
                : threshold == 5000000 ? 10000000
                                       : 250000;
    put(L"threshold", num(threshold));
  }
  if (id == 37 || id == 53) {
    if (put(L"alerts", num(!alerts)))
      alerts = !alerts;
  }
  if (id >= 40 && id <= 43) {
    int k = rulepage * 4 + id - 40;
    if (k < int(rules.size()))
      change(rules[k], false);
  }
  if (id == 44 && rulepage)
    rulepage--;
  if (id == 45)
    rulepage++;
  if (id == 46)
    refresh();
  if (id == 47) {
    quiet.clear();
    storeQuiet();
  }
  if (id == 48 &&
      ask(tr(L"Удалить все исходящие правила с префиксом Aether NC | и выключить автозапрет?",
             L"Remove all outbound blocks prefixed with Aether NC | and disable automatic blocking?"))) {
    if (!put(L"auto", L"0"))
      return;
    autoLimit = false;
    refresh();
    auto copy = rules;
    for (auto &s : copy)
      change(s, false, true);
    if (rules.size())
      msg(tr(L"Остались правила. Проверь брандмауэр Windows.", L"Some rules remain. Check Windows Firewall."));
  }
  if (id == 50)
    period = period == 1 ? 7 : period == 7 ? 30 : 1;
  if (id == 51 || id == 52)
    report(period, id == 52);
  if (id == 54)
    msg(tr(L"Aether Network Control 0.2.0\n\nКнопка периода переключает 1, 7 и 30 дней. «Сигналы» управляют "
           L"уведомлениями. Для выхода нажми правой кнопкой на значок в трее.\n\nШкала Windows включает "
           L"System, каталог Windows и Defender. Это оценка, а не жёсткая квота. Автозапрет касается только "
           L"wuauserv и DoSvc. BITS обслуживает также сторонние программы. Правила остаются после "
           L"выхода.\n\nНастройки и данные\n",
           L"Aether Network Control 0.2.0\n\nClick the period to cycle through 1, 7 and 30 days. Alerts "
           L"toggles notifications. Right-click the tray icon to exit.\n\nWindows includes System, the Windows "
           L"directory and Defender. This is an estimate. Automatic blocking only covers wuauserv and DoSvc. "
           L"Other apps may also use BITS. Rules remain after exit.\n\nLocal settings and data\n") +
        dir +
        tr(L"\n\nАдреса проверок можно изменить в настройках. При VPN проверки могут идти через туннель.",
           L"\n\nSet network targets in Settings. Probes may follow a VPN tunnel."));
  if (id == 60 || id == 61)
    ShowWindow(win, SW_HIDE);
  if (id == 62) {
    DestroyWindow(win);
    return;
  }
  InvalidateRect(win, 0, FALSE);
}
void traymenu() {
  POINT p;
  GetCursorPos(&p);
  HMENU m = CreatePopupMenu();
  AppendMenuW(m, 0, 1, tr(L"Открыть", L"Open"));
  AppendMenuW(m, alerts ? MF_CHECKED : 0, 53, tr(L"Уведомления", L"Notifications"));
  AppendMenuW(m, 0, 10, tr(L"Проверить сеть", L"Check network"));
  AppendMenuW(m, 0, 5, tr(L"Настройки", L"Settings"));
  AppendMenuW(m, 0, 62, tr(L"Выход", L"Exit"));
  SetForegroundWindow(win);
  int id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, win, 0);
  DestroyMenu(m);
  if (id == 5) {
    visible();
    action(5);
  } else if (id == 1)
    visible();
  else if (id)
    action(id);
}
int hit(LPARAM l) {
  POINT p{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
  for (auto &b : buttons)
    if (PtInRect(&b.rect, p))
      return b.id;
  return -1;
}
UINT taskbar;
bool hasTray = false;
void addTray() {
  tray.cbSize = sizeof tray;
  tray.hWnd = win;
  tray.uID = 1;
  tray.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  tray.uCallbackMessage = WM_APP + 1;
  tray.hIcon = LoadIconW(GetModuleHandleW(0), MAKEINTRESOURCEW(2));
  wcscpy(tray.szTip, L"Aether Network Control");
  hasTray = Shell_NotifyIconW(NIM_ADD, &tray);
}
LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
  if (taskbar && m == taskbar) {
    addTray();
    if (!hasTray)
      visible();
    return 0;
  }
  switch (m) {
  case WM_APP + 1:
    if (lp == WM_LBUTTONUP || lp == NIN_BALLOONUSERCLICK)
      visible();
    if (lp == WM_RBUTTONUP)
      traymenu();
    return 0;
  case WM_APP + 2: {
    auto v = (vector<Probe> *)lp;
    S s;
    for (auto &p : *v)
      if (!p.addr.empty())
        s += p.addr + L"=" + p.info + L"  ";
    if (probes.size() > 3 && probes[3].ms >= 0 && (*v)[3].ms < 0)
      notify(tr(L"DNS роутера   ", L"Router DNS   ") + (*v)[3].info);
    if (recent == tr(L"Ожидание данных", L"Waiting for data") ||
        recent.find(tr(L"Последняя проверка", L"Last check")) == 0)
      recent = tr(L"Последняя проверка   •   ", L"Last check   •   ") + date(0, true).substr(11);
    probes.swap(*v);
    delete v;
    checking = false;
    record(s);
    InvalidateRect(w, 0, FALSE);
    return 0;
  }
  case WM_ERASEBKGND:
    return 1;
  case WM_PAINT: {
    PAINTSTRUCT a;
    HDC dst = BeginPaint(w, &a);
    dc = CreateCompatibleDC(dst);
    auto bitmap = CreateCompatibleBitmap(dst, W, H);
    auto old = SelectObject(dc, bitmap);
    SetBkMode(dc, TRANSPARENT);
    render();
    BitBlt(dst, 0, 0, W, H, dc, 0, 0, SRCCOPY);
    SelectObject(dc, old);
    DeleteObject(bitmap);
    DeleteDC(dc);
    EndPaint(w, &a);
    return 0;
  }
  case WM_TIMER:
    tick();
    return 0;
  case WM_LBUTTONDOWN: {
    int id = hit(lp);
    if (id == -1 && GET_Y_LPARAM(lp) < 70) {
      ReleaseCapture();
      SendMessageW(w, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    } else if (id >= 0) {
      S path;
      for (auto &b : buttons)
        if (b.id == id)
          path = b.path;
      if ((id == 60 || id == 61) && !hasTray) {
        if (ask(tr(L"Трей недоступен. Выйти?", L"Tray unavailable. Exit?")))
          DestroyWindow(w);
      } else
        action(id, path);
    }
    return 0;
  }
  case WM_MOUSELEAVE:
    hover = -1;
    InvalidateRect(w, 0, FALSE);
    return 0;
  case WM_MOUSEMOVE: {
    TRACKMOUSEEVENT track{sizeof(TRACKMOUSEEVENT), TME_LEAVE, w, 0};
    TrackMouseEvent(&track);
    int i = hit(lp);
    if (i != hover) {
      hover = i;
      InvalidateRect(w, 0, FALSE);
    }
    SetCursor(LoadCursorW(0, i < 0 ? IDC_ARROW : IDC_HAND));
    return 0;
  }
  case WM_MOUSEWHEEL:
    if (tab == 2)
      action(GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 20 : 21);
    return 0;
  case WM_KEYDOWN:
    if (wp == VK_ESCAPE)
      SendMessageW(w, WM_CLOSE, 0, 0);
    if (wp >= '1' && wp <= '5')
      action(wp - '0');
    if (wp == VK_F5 && !editing)
      runcheck();
    if (wp == 'Q' && GetKeyState(VK_CONTROL) < 0)
      DestroyWindow(w);
    return 0;
  case WM_CLOSE:
    if (hasTray)
      ShowWindow(w, SW_HIDE);
    else
      DestroyWindow(w);
    return 0;
  case WM_QUERYENDSESSION:
    save();
    return TRUE;
  case WM_DESTROY:
    KillTimer(w, 1);
    Shell_NotifyIconW(NIM_DELETE, &tray);
    PostQuitMessage(0);
    return 0;
  }
  return DefWindowProcW(w, m, wp, lp);
}
int WINAPI wWinMain(HINSTANCE h, HINSTANCE, LPWSTR cmd, int) {
  HANDLE one = CreateMutexW(0, FALSE, L"Local\\AetherNetworkControl.v01");
  if (!one || GetLastError() == ERROR_ALREADY_EXISTS) {
    HWND w = FindWindowW(L"AetherNC", 0);
    if (w) {
      ShowWindow(w, SW_SHOW);
      SetForegroundWindow(w);
    }
    return 0;
  }
  wchar_t path[MAX_PATH] = {};
  GetWindowsDirectoryW(path, MAX_PATH);
  windir = lower(path);
  GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
  programdata = lower(path);
  if (FAILED(SHGetFolderPathW(0, CSIDL_LOCAL_APPDATA, 0, 0, path)))
    return 1;
  dir = S(path) + L"\\AetherNetworkControl\\";
  if (!CreateDirectoryW(dir.c_str(), 0) && GetLastError() != ERROR_ALREADY_EXISTS) {
    msg(tr(L"Нет доступа к папке данных.", L"Cannot access the data folder."));
    return 1;
  }
  ini = dir + L"settings.ini";
  bool upgrading = get(L"Language").empty() && !get(L"Router").empty();
  russian = get(L"Language", upgrading ? L"ru" : L"en") == L"ru";
  recent = tr(L"Ожидание данных", L"Waiting for data");
  if (get(L"Language").empty())
    put(L"Language", russian ? L"ru" : L"en");
  if (get(L"monitor").empty())
    put(L"monitor", upgrading ? L"1" : L"0");
  CoInitializeEx(0, COINIT_APARTMENTTHREADED);
  WSADATA ws;
  WSAStartup(MAKEWORD(2, 2), &ws);
  INetFwPolicy2 *policy = nullptr;
  if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), 0, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                                 (void **)&policy))) {
    policy->get_Rules(&fw);
    policy->Release();
    refresh();
  }
  Gdiplus::GdiplusStartupInput input;
  ULONG_PTR token;
  Gdiplus::GdiplusStartup(&token, &input, 0);
  auto res = FindResourceW(h, MAKEINTRESOURCEW(3), RT_RCDATA);
  if (res && SUCCEEDED(CreateStreamOnHGlobal(0, TRUE, &stream))) {
    stream->Write(LockResource(LoadResource(h, res)), SizeofResource(h, res), 0);
    LARGE_INTEGER z{};
    stream->Seek(z, 0, 0);
    dial = Gdiplus::Image::FromStream(stream);
  }
  WNDCLASSW c{};
  c.lpfnWndProc = proc;
  c.hInstance = h;
  c.lpszClassName = L"AetherNC";
  c.hIcon = LoadIconW(h, MAKEINTRESOURCEW(2));
  c.hCursor = LoadCursorW(0, IDC_ARROW);
  RegisterClassW(&c);
  win = CreateWindowExW(WS_EX_APPWINDOW, c.lpszClassName, title.c_str(), WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX,
                        (GetSystemMetrics(0) - W) / 2, max(0, int(GetSystemMetrics(1) - H) / 2), W, H, 0, 0, h,
                        0);
  if (!win)
    return 2;
  taskbar = RegisterWindowMessageW(L"TaskbarCreated");
  addTray();
  setupTargets();
  interval = integer(get(L"seconds", L"60"));
  if (interval != 30 && interval != 120 && interval != 300)
    interval = 60;
  startHidden = get(L"startHidden") == L"1";
  alerts = get(L"alerts") != L"0";
  monitor = get(L"monitor", upgrading ? L"1" : L"0") != L"0";
  autoLimit = get(L"auto") == L"1";
  threshold = max<U>(1000, integer(get(L"threshold", L"1000000")));
  for (auto &s : split(readfile(dir + L"quiet.txt"), '\n'))
    if (s.size())
      quiet.insert(s);
  startday();
  spent = previous + osTotal(today);
  trace();
  record(tr(L"Старт ETW ", L"ETW start ") + num(errorETW));
  lastTick = GetTickCount64();
  if (monitor)
    runcheck();
  if (!hasTray || (!startHidden && S(cmd) != L"/tray" && S(cmd) != L"--tray") || S(cmd) == L"--show")
    visible();
  SetTimer(win, 1, 1000, 0);
  MSG m;
  while (GetMessageW(&m, 0, 0, 0) > 0) {
    TranslateMessage(&m);
    DispatchMessageW(&m);
  }
  if (session)
    ControlTraceW(session, 0, &prop.p, EVENT_TRACE_CONTROL_STOP);
  if (consumer != INVALID_PROCESSTRACE_HANDLE)
    CloseTrace(consumer);
  snapshot();
  save();
  record(tr(L"Выход. Потери ETW ", L"Exit. ETW loss ") + num(lost));
  if (fw)
    fw->Release();
  delete dial;
  if (stream)
    stream->Release();
  Gdiplus::GdiplusShutdown(token);
  CoUninitialize();
  CloseHandle(one);
  ExitProcess(0);
}
