#pragma once
// Prefer a physical network interface so a virtual tunnel does not replace LAN probes.
struct NetworkTargets {
  S router, dns;
};
NetworkTargets detectTargets() {
  ULONG n = 16384;
  vector<unsigned char> bytes(n);
  DWORD result = ERROR_BUFFER_OVERFLOW;
  for (int pass = 0; pass < 3 && result == ERROR_BUFFER_OVERFLOW; pass++) {
    bytes.resize(n);
    result = GetAdaptersAddresses(AF_INET,
                                  GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST,
                                  0, (IP_ADAPTER_ADDRESSES *)bytes.data(), &n);
  }
  NetworkTargets out;
  if (result)
    return out;
  ULONG best = 0xffffffff;
  auto ip = [](SOCKET_ADDRESS a) -> S {
    wchar_t s[64] = {};
    if (a.lpSockaddr && a.lpSockaddr->sa_family == AF_INET &&
        InetNtopW(AF_INET, &((sockaddr_in *)a.lpSockaddr)->sin_addr, s, 64))
      return s;
    return {};
  };
  for (auto p = (IP_ADAPTER_ADDRESSES *)bytes.data(); p; p = p->Next) {
    if (p->OperStatus != IfOperStatusUp || !p->FirstGatewayAddress || p->Ipv4Metric >= best ||
        (p->IfType != IF_TYPE_ETHERNET_CSMACD && p->IfType != IF_TYPE_IEEE80211))
      continue;
    S gw = ip(p->FirstGatewayAddress->Address);
    if (gw.empty() || gw == L"0.0.0.0")
      continue;
    out = {gw, L""};
    best = p->Ipv4Metric;
    for (auto q = p->FirstDnsServerAddress; q; q = q->Next) {
      S s = ip(q->Address);
      if (!s.empty() && s != gw) {
        out.dns = s;
        break;
      }
    }
  }
  return out;
}
const wchar_t *fields[] = {L"Router", L"Gateway", L"DNS"};
bool validIp(const S &s) {
  IN_ADDR a{};
  return s.empty() ||
         (InetPtonW(AF_INET, s.c_str(), &a) == 1 && a.S_un.S_un_b.s_b1 != 0 && a.S_un.S_un_b.s_b1 < 224);
}
void setupTargets() {
  auto network = detectTargets();
  auto address = [](const wchar_t *k, S fallback) {
    S s = get(k);
    return validIp(s) && !s.empty() ? s : fallback;
  };
  S router = address(fields[0], network.router);
  probes = {{L"Router", router},
            {L"ISP", address(fields[1], L"")},
            {L"External", L"1.1.1.1"},
            {L"DNS", router},
            {L"Custom", address(fields[2], network.dns)},
            {L"AdGuard I", L"94.140.14.14"},
            {L"AdGuard II", L"94.140.15.15"},
            {L"Cloudflare", L"1.1.1.1"},
            {L"Yandex", L"77.88.8.8"}};
}
INT_PTR CALLBACK editTargets(HWND w, UINT m, WPARAM a, LPARAM) {
  if (m == WM_INITDIALOG) {
    SetWindowTextW(w, tr(L"Адреса проверок", L"Network targets"));
    const wchar_t *captions[] = {tr(L"Роутер", L"Router"), tr(L"Шлюз провайдера", L"ISP hop"),
                                 tr(L"Доп. DNS", L"Extra DNS")};
    for (int i = 0; i < 3; i++) {
      SetDlgItemTextW(w, 110 + i, captions[i]);
      SendDlgItemMessageW(w, 120 + i, EM_LIMITTEXT, 15, 0);
      SetDlgItemTextW(w, 120 + i, get(fields[i]).c_str());
    }
    SetDlgItemTextW(w, 130,
                    tr(L"Пустые поля включают автоопределение роутера и DNS. Шлюз провайдера можно пропустить.",
                       L"Leave router and DNS blank for auto detection. The ISP hop is optional."));
    SetDlgItemTextW(w, IDOK, tr(L"Сохранить", L"Save"));
    SetDlgItemTextW(w, IDCANCEL, tr(L"Отмена", L"Cancel"));
    return TRUE;
  }
  if (m == WM_COMMAND && LOWORD(a) == IDCANCEL) {
    EndDialog(w, 0);
    return TRUE;
  }
  if (m == WM_COMMAND && LOWORD(a) == IDOK) {
    S values[3];
    wchar_t s[32] = {};
    for (int i = 0; i < 3; i++) {
      GetDlgItemTextW(w, 120 + i, s, 32);
      values[i] = s;
      if (!validIp(values[i])) {
        MessageBoxW(w, tr(L"Проверь адрес IPv4.", L"Check the IPv4 address."), title.c_str(),
                    MB_OK | MB_ICONWARNING);
        SetFocus(GetDlgItem(w, 120 + i));
        return TRUE;
      }
    }
    for (int i = 0; i < 3; i++)
      if (!put(fields[i], values[i]))
        return TRUE;
    EndDialog(w, 1);
    return TRUE;
  }
  return FALSE;
}
