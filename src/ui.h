#pragma once
constexpr int W = 820, H = 552;
constexpr COLORREF gold = RGB(238, 188, 115), amber = RGB(255, 185, 79), milk = RGB(248, 233, 206),
                   mint = RGB(129, 223, 187), dull = RGB(185, 181, 160), rust = RGB(236, 126, 91),
                   dark = RGB(15, 22, 22), edge = RGB(88, 74, 51);
int tab = 0, page = 0, rulepage = 0, period = 1, hover = -1;
bool byRate = false;
struct Button {
  RECT rect;
  int id;
  S path;
};
vector<Button> buttons;
vector<S> rows;
