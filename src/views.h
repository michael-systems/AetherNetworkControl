#pragma once
void btn(int id, int x, int y, int w, S s, bool on = false, int h = 31) {
  buttons.push_back({{x, y, x + w, y + h}, id, {}});
  box(x, y, w, h, on || hover == id ? gold : edge);
  box(x + 1, y + 1, w - 2, h - 2, on ? RGB(96, 60, 30) : hover == id ? RGB(60, 64, 55) : RGB(36, 45, 43));
  box(x + 2, y + 2, w - 4, 1, on ? RGB(152, 100, 47) : RGB(56, 63, 58));
  label(x + 3, y, w - 6, h, s, 15, on ? milk : gold, DT_CENTER);
}
void panel(int x, int y, int w, int h) {
  box(x, y, w, h, edge);
  box(x + 1, y + 1, w - 2, h - 2, dark);
}
void dashboard() {
  gauge();
  label(114, 295, 108, 38, sizeText(spent), 18, amber, DT_CENTER, true);
  label(24, 397, 288, 26, tr(L"Windows  /  месяц  •  500 МБ", L"Windows  /  month  •  500 MB"), 16, gold,
        DT_CENTER);
  label(28, 424, 280, 24,
        autoLimit ? tr(L"Автоправила включены", L"Automatic rules enabled")
                  : tr(L"Только наблюдение", L"Monitor only"),
        14, autoLimit ? amber : dull, DT_CENTER);
  panel(321, 138, 471, 93);
  label(340, 148, 207, 23, tr(L"ПРИЁМ   ↓", L"RECEIVE   ↓"), 14, mint);
  label(565, 148, 206, 23, tr(L"ОТПРАВКА   ↑", L"SEND   ↑"), 14, gold);
  label(339, 174, 217, 44, sizeText(down) + tr(L"/с", L"/s"), 26, milk, 0, true);
  label(564, 174, 220, 44, sizeText(up) + tr(L"/с", L"/s"), 26, milk, 0, true);
  label(322, 238, 440, 29,
        tr(L"Суммарная скорость   /   последние 100 отсчётов", L"Combined speed   /   last 100 samples"), 14,
        dull);
  panel(321, 270, 471, 84);
  U mx = max<U>(1000, *max_element(history, history + 100));
  for (int i = 1; i < 4; i++)
    box(324, 270 + 21 * i, 465, 1, RGB(34, 48, 44));
  for (int i = 1; i < 100; i++)
    line(329 + (i - 1) * 455 / 99, 346 - history[i - 1] * 69 / mx, 329 + i * 455 / 99,
         346 - history[i] * 69 / mx, mint, 2);
  Count t;
  for (auto &a : today)
    t.add(a.second);
  label(322, 363, 462, 28,
        tr(L"Сегодня     ↓ ", L"Today     ↓ ") + sizeText(t.rx) + L"      ↑ " + sizeText(t.tx) + L"     LAN  " +
            sizeText(t.local),
        16, gold);
  S leader;
  U peak = 0;
  for (auto &a : rates)
    if (a.second > peak)
      leader = base(a.first), peak = a.second;
  label(322, 397, 464, 25,
        peak
            ? tr(L"Сейчас лидирует   ", L"Most active   ") + leader + L"   " + sizeText(peak) + tr(L"/с", L"/s")
            : tr(L"Нет внешней активности", L"No external activity"),
        16, milk);
  label(322, 430, 464, 25, recent, 14, dull);
}
void diagnostics() {
  label(28, 125, 230, 25, tr(L"КОНТРОЛЬНАЯ ТОЧКА", L"TARGET"), 13, gold);
  label(258, 125, 165, 25, L"IPv4", 13, gold);
  label(449, 125, 147, 25, tr(L"ОТВЕТ", L"RESPONSE"), 13, gold);
  label(613, 125, 180, 25, tr(L"СБОИ / ПРОБЫ", L"FAILURES / TESTS"), 13, gold);
  int y = 154;
  int index = 0;
  S names[] = {tr(L"Роутер   •   ICMP", L"Router   •   ICMP"),
               tr(L"Шлюз ISP   •   ICMP", L"ISP hop   •   ICMP"),
               tr(L"Внешний   •   ICMP", L"External   •   ICMP"),
               tr(L"Роутер   •   DNS", L"Router   •   DNS"),
               tr(L"Доп. DNS", L"Extra DNS"),
               L"AdGuard I",
               L"AdGuard II",
               L"Cloudflare",
               tr(L"Яндекс", L"Yandex")};
  for (auto &p : probes) {
    box(28, y + 11, 7, 7, p.ms == -2 ? dull : p.ms < 0 ? rust : mint);
    label(46, y, 207, 28, names[index++]);
    label(258, y, 185, 28, p.addr.empty() ? tr(L"Не задан", L"Not set") : p.addr, 15, dull);
    label(449, y, 160, 28, p.ms == -2 ? S(L"—") : (p.ms >= 0 ? num(p.ms) + tr(L" мс", L" ms") : p.info), 15,
          p.ms < 0 ? rust : mint);
    label(613, y, 180, 28,
          num(p.fail) + L" / " + num(p.count) + (p.count ? L"    " + num(100 * p.fail / p.count) + L"%" : L""));
    y += 28;
  }
  btn(10, 28, 426, 161, checking ? tr(L"Проверяю…", L"Checking…") : tr(L"Проверить", L"Check now"));
  btn(11, 201, 426, 202,
      monitor ? tr(L"Автопробы  •  ", L"Auto checks  •  ") + num(interval) + tr(L" с", L" s")
              : tr(L"Автопробы  •  выкл", L"Auto checks  •  off"),
      monitor);
  label(419, 426, 374, 31, tr(L"ICMP и DNS через текущий маршрут", L"ICMP and DNS via the active route"), 14,
        dull);
}
void inspector() {
  vector<S> names;
  for (auto &a : today)
    names.push_back(a.first);
  auto value = [](const S &s) { return byRate ? (rates.count(s) ? rates.at(s) : 0) : today.at(s).bytes(); };
  stable_sort(names.begin(), names.end(), [&](auto &a, auto &b) { return value(a) > value(b); });
  int last = (int(names.size()) + 6) / 7;
  page = min(page, max(0, last - 1));
  label(30, 124, 236, 26, tr(L"ПРОЦЕСС  /  СЕГОДНЯ", L"PROCESS  /  TODAY"), 13, gold);
  label(280, 124, 116, 26, tr(L"ПРИЁМ", L"RECEIVED"), 13, gold);
  label(405, 124, 110, 26, tr(L"ОТПРАВКА", L"SENT"), 13, gold);
  label(535, 124, 93, 26, L"LAN", 13, gold);
  label(655, 124, 137, 26, tr(L"СЕЙЧАС", L"CURRENT"), 13, gold);
  rows.clear();
  for (int i = page * 7; i < min(int(names.size()), page * 7 + 7); i++) {
    auto &s = names[i];
    auto &v = today[s];
    int y = 154 + i % 7 * 29;
    buttons.push_back({{26, y, 794, y + 28}, 100 + i % 7, s});
    rows.push_back(s);
    if (selected == s || hover == 100 + i % 7)
      box(26, y, 768, 28, RGB(59, 60, 47));
    label(31, y, 238, 28,
          (blocked(s)       ? S(L"× ")
           : quiet.count(s) ? S(L"· ")
                            : S()) +
              base(s),
          15,
          blocked(s)     ? rust
          : systemApp(s) ? amber
                         : milk);
    label(280, y, 119, 28, sizeText(v.rx));
    label(405, y, 119, 28, sizeText(v.tx));
    label(535, y, 110, 28, sizeText(v.local), 15, dull);
    label(655, y, 140, 28, sizeText(rates[s]) + tr(L"/с", L"/s"), 15, mint);
  }
  if (names.empty())
    label(30, 200, 740, 42,
          errorETW ? tr(L"Сбор ETW недоступен. Код ", L"ETW unavailable. Code ") + num(errorETW)
                   : tr(L"Ожидание первых сетевых событий…", L"Waiting for network events…"),
          18, dull, DT_CENTER);
  label(30, 357, 760, 25,
        selected.empty() ? tr(L"Выбери программу для управления", L"Select an application to manage")
                         : selected,
        14, gold);
  label(30, 383, 760, 25,
        selected.empty()
            ? tr(L"Янтарным выделены процессы категории Windows", L"Windows processes appear in amber")
            : tr(L"Последний адрес   ", L"Last address   ") + peer[selected],
        14, dull);
  btn(20, 28, 422, 34, L"‹");
  label(65, 422, 75, 31, num(page + 1) + L"/" + num(max(1, last)), 14, milk, DT_CENTER);
  btn(21, 143, 422, 34, L"›");
  btn(22, 186, 422, 137, byRate ? tr(L"По скорости", L"By speed") : tr(L"По объёму", L"By volume"));
  btn(23, 332, 422, 150,
      quiet.count(selected) ? tr(L"Вернуть сигналы", L"Unmute") : tr(L"Без сигналов", L"Mute"));
  btn(24, 491, 422, 186,
      blocked(selected) ? tr(L"Снять запрет", L"Unblock") : tr(L"Запретить выход", L"Block outbound"));
  btn(25, 686, 422, 108, tr(L"Детали", L"Details"));
}
void control() {
  label(28, 126, 742, 26,
        tr(L"Исходящие подключения   /   все сети, включая LAN",
           L"Outbound connections   /   all networks, including LAN"),
        16, gold);
  for (int i = 0; i < 4; i++)
    btn(30 + i, 28 + i * 151, 160, 143, (blocked(services[i]) ? S(L"× ") : S()) + services[i].substr(4),
        blocked(services[i]));
  btn(34, 632, 160, 160, tr(L"Выбрать EXE…", L"Choose EXE…"));
  btn(35, 28, 202, 292,
      autoLimit ? tr(L"500 МБ   •   автозапрет включён", L"500 MB   •   auto block on")
                : tr(L"500 МБ   •   только наблюдение", L"500 MB   •   monitor only"),
      autoLimit);
  btn(36, 330, 202, 218, tr(L"Всплеск  ≥  ", L"Spike  ≥  ") + sizeText(threshold) + tr(L"/с", L"/s"));
  btn(37, 558, 202, 234,
      alerts ? tr(L"Уведомления включены", L"Notifications on")
             : tr(L"Уведомления выключены", L"Notifications off"),
      alerts);
  label(28, 245, 700, 25,
        tr(L"ПРАВИЛА AETHER   /   нажми на строку, чтобы снять запрет",
           L"AETHER RULES   /   click a row to remove a block"),
        13, gold);
  rulepage = min(rulepage, max(0, (int(rules.size()) - 1) / 4));
  if (!fw || rules.empty())
    label(28, 278, 755, 31,
          !fw ? tr(L"Брандмауэр недоступен", L"Firewall unavailable")
              : tr(L"Нет созданных правил", L"No rules created"),
          16, dull);
  for (int i = 0; i < 4 && i + rulepage * 4 < int(rules.size()); i++)
    btn(40 + i, 28, 275 + i * 33, 764, rules[i + rulepage * 4], false, 29);
  btn(44, 28, 423, 43, L"‹");
  btn(45, 76, 423, 43, L"›");
  btn(46, 132, 423, 160, tr(L"Обновить список", L"Refresh list"));
  btn(47, 306, 423, 219, tr(L"Вернуть все сигналы", L"Unmute all apps"));
  btn(48, 538, 423, 254, tr(L"Снять все запреты Aether", L"Remove all Aether blocks"));
}
void settingsPanel() {
  label(29, 123, 370, 28, tr(L"ИНТЕРФЕЙС", L"INTERFACE"), 14, gold);
  label(421, 123, 371, 28, tr(L"НАБЛЮДЕНИЕ", L"MONITORING"), 14, gold);
  panel(28, 155, 373, 242);
  panel(419, 155, 373, 242);
  auto row = [](int x, int y, int id, S text, S value, bool state = false) {
    label(x, y, 168, 33, text, 15, milk);
    btn(id, x + 169, y, 166, value, state, 33);
  };
  row(46, 170, 71, tr(L"Язык интерфейса", L"Language"), tr(L"Русский  /  EN", L"English  /  RU"));
  row(46, 217, 72, tr(L"При запуске", L"On launch"),
      startHidden ? tr(L"В трей", L"Minimize to tray") : tr(L"Открыть окно", L"Show window"), startHidden);
  row(46, 264, 37, tr(L"Уведомления", L"Notifications"),
      alerts ? tr(L"Включены", L"On") : tr(L"Выключены", L"Off"), alerts);
  row(46, 311, 36, tr(L"Порог всплеска", L"Spike threshold"), sizeText(threshold) + tr(L"/с", L"/s"));
  label(46, 356, 340, 26, tr(L"Изменения сохраняются сразу", L"Changes are saved immediately"), 13, dull);
  row(437, 170, 11, tr(L"Автопроверки", L"Auto checks"),
      monitor ? tr(L"Включены", L"On") : tr(L"Выключены", L"Off"), monitor);
  row(437, 217, 73, tr(L"Интервал", L"Interval"), num(interval) + tr(L" секунд", L" seconds"));
  row(437, 264, 74, tr(L"Адреса IPv4", L"IPv4 targets"), tr(L"Изменить…", L"Edit…"));
  row(437, 311, 75, tr(L"Исключения", L"Muted apps"),
      tr(L"Список", L"View list") + S(L"  (") + num(quiet.size()) + L")");
  label(437, 356, 339, 26,
        tr(L"Проверки отправляют ICMP и DNS (ya.ru)", L"Checks send ICMP and DNS queries (ya.ru)"), 13, dull);
  label(28, 410, 764, 26, L"Aether Network Control   /   0.2.0   •   Michael Systems", 16, gold);
  label(28, 437, 764, 21,
        tr(L"Настройки и журналы    %LOCALAPPDATA%\\AetherNetworkControl",
           L"Settings and logs    %LOCALAPPDATA%\\AetherNetworkControl"),
        14, dull);
}
void render() {
  buttons.clear();

  for (int y = 0; y < H; y++) {
    int i = 23 - y * 16 / H;
    box(0, y, W, 1, RGB(i + 8, i + 17, i + 17));
  }
  for (int border : {1, 5}) {
    auto color = border == 1 ? edge : RGB(9, 13, 12);
    box(border, border, W - 2 * border, 1, color);
    box(border, H - 1 - border, W - 2 * border, 1, color);
    box(border, border, 1, H - 2 * border, color);
    box(W - 1 - border, border, 1, H - 2 * border, color);
  }
  for (int x : {14, W - 14})
    for (int y : {14, H - 14}) {
      box(x - 3, y - 3, 7, 7, edge);
      line(x - 3, y - 3, x + 4, y + 4, dark);
    }
  drawIcon();
  label(82, 12, 193, 31, L"A E T H E R", 24, gold, 0, true);
  label(83, 42, 216, 18, L"N E T W O R K   C O N T R O L", 11, dull);
  buttons.push_back({{267, 14, 462, 62}, 70, {}});
  line(258, 38, 283, 38, edge);
  line(445, 38, 464, 38, edge);
  for (int x : {258, 464}) {
    line(x - 3, 38, x + 4, 38, gold);
    line(x, 35, x, 42, gold);
    box(x - 1, 37, 3, 3, gold);
  }
  label(279, 18, 171, 40, L"Michael Systems", 19, hover == 70 ? amber : gold, DT_CENTER, true);
  if (hover == 70)
    label(261, 51, 206, 17, homeUrl(), 12, milk, DT_CENTER);
  S st = ioerr      ? tr(L"Ошибка журнала", L"Log error")
         : errorETW ? tr(L"ETW • код ", L"ETW • code ") + num(errorETW)
         : lost     ? tr(L"Потери ETW • ", L"ETW loss • ") + num(lost)
                    : tr(L"ETW  •  наблюдение", L"ETW  •  monitoring");
  label(489, 22, 154, 32, st, 14, ioerr || errorETW || lost ? rust : mint);
  btn(60, 647, 23, 87, tr(L"В трей", L"To tray"));
  btn(61, 742, 23, 49, L"×");
  S tabs[] = {tr(L"Обзор", L"Overview"), tr(L"Диагностика", L"Network Diagnostics"),
              tr(L"Трафик", L"Traffic Inspector"), tr(L"Контроль Windows", L"Windows Control"),
              tr(L"Настройки", L"Settings")};
  for (int i = 0; i < 5; i++)
    btn(1 + i, 27 + 155 * i, 74, 148, tabs[i], tab == i, 36);
  if (!tab)
    dashboard();
  if (tab == 1)
    diagnostics();
  if (tab == 2)
    inspector();
  if (tab == 3)
    control();
  if (tab == 4)
    settingsPanel();
  line(27, 472, 792, 472, edge);
  label(28, 482, 97, 32, tr(L"Журнал", L"Reports"), 16, gold);
  btn(50, 121, 484, 150,
      period == 1   ? tr(L"Сегодня", L"Today")
      : period == 7 ? tr(L"7 дней", L"7 days")
                    : tr(L"30 дней", L"30 days"));
  btn(51, 282, 484, 135, L"Markdown");
  btn(52, 427, 484, 99, L"JSON");
  btn(53, 537, 484, 108, tr(L"Сигналы", L"Alerts"), alerts);
  btn(54, 655, 484, 137, tr(L"Справка", L"Help"));
  label(28, 519, 767, 21,
        tr(L"0.2.0   /   TCP + UDP   •   только за время работы   •   VPN может удвоить учёт   •   закрытие "
           L"сворачивает в трей",
           L"0.2.0   /   TCP + UDP   •   while running only   •   VPN may double count traffic   •   close to "
           L"tray"),
        12, dull);
}
