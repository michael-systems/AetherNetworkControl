#pragma once
S makeReport(int days, bool js) {
  S out = js ? L"{\"version\":1,\"units\":\"bytes\",\"source\":\"ETW observed only\",\"days\":["
             : tr(L"# Aether Network Control\n\nНаблюдаемые события ETW за время работы программы. VPN может "
                  L"давать повторный учёт. Все объёмы в байтах.\n",
                  L"# Aether Network Control\n\nETW events observed while running. VPNs may double count "
                  L"traffic. All totals in bytes.\n");
  for (int i = days - 1; i >= 0; i--) {
    S d = date(i), log = readfile(dir + d + L".log");
    auto data = i ? load(d) : today;
    if (js) {
      if (i < days - 1)
        out += L",";
      out += L"{\"date\":" + json(d) + L",\"events\":[";
      bool first = true;
      for (auto &line : split(log, '\n'))
        if (!line.empty()) {
          if (!first)
            out += L",";
          out += json(line);
          first = false;
        }
      out += L"],\"apps\":[";
    } else
      out += L"\n## " + d + L"\n\n" +
             (data.empty() ? S(tr(L"Нет данных о трафике.\n", L"No traffic recorded.\n"))
                           : S(tr(L"| Процесс | Получено | Отправлено | Локально |\n|---|---:|---:|---:|\n",
                                  L"| Process | Received | Sent | Local |\n|---|---:|---:|---:|\n")));
    bool first = true;
    for (auto &a : data) {
      auto &v = a.second;
      if (js) {
        if (!first)
          out += L",";
        first = false;
        out += L"{\"path\":" + json(a.first) + L",\"rx\":" + num(v.rx) + L",\"tx\":" + num(v.tx) +
               L",\"lan\":" + num(v.local) + L"}";
      } else
        out += L"| " + a.first + L" | " + num(v.rx) + L" | " + num(v.tx) + L" | " + num(v.local) + L" |\n";
    }
    out += js ? S(L"]}") : L"\n~~~text\n" + log + L"~~~\n";
  }
  if (js)
    out += L"]}";
  return out;
}
