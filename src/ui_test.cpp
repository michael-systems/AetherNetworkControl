// Offline UI fixture. Same views as Windows, Cairo backend for CI. No network or Windows services.
#include <cairo.h>
#include <locale>
#include <codecvt>
#include <cassert>
#include <set>
#include "core.h"
#define RGB(r, g, b) ((r) * 65536 + (g) * 256 + (b))
using COLORREF = int;
struct RECT {
  int left, top, right, bottom;
};
constexpr int DT_CENTER = 1;
#include "ui.h"
static cairo_t *dc;
void color(int c) { cairo_set_source_rgb(dc, (c >> 16) / 255., ((c >> 8) & 255) / 255., (c & 255) / 255.); }
void box(int x, int y, int w, int h, int c) {
  color(c);
  cairo_rectangle(dc, x, y, w, h);
  cairo_fill(dc);
}
void line(int x, int y, int a, int b, int c, int z = 1) {
  color(c);
  cairo_set_line_width(dc, z);
  cairo_move_to(dc, x + .5, y + .5);
  cairo_line_to(dc, a + .5, b + .5);
  cairo_stroke(dc);
}
void label(int x, int y, int w, int h, S s, int z = 15, int c = milk, int align = 0, bool serif = false) {
  bool signature = s == L"Michael Systems";
  cairo_select_font_face(dc, serif ? "Liberation Serif" : "Liberation Sans",
                         signature ? CAIRO_FONT_SLANT_ITALIC : CAIRO_FONT_SLANT_NORMAL,
                         serif && !signature ? CAIRO_FONT_WEIGHT_BOLD : CAIRO_FONT_WEIGHT_NORMAL);
  cairo_set_font_size(dc, z);
  color(c);
  string text = wstring_convert<codecvt_utf8<wchar_t>>{}.to_bytes(s);
  cairo_text_extents_t t;
  cairo_text_extents(dc, text.c_str(), &t);
  if (t.width > w)
    fprintf(stderr, "Check width %g/%d %s\n", t.width, w, text.c_str());
  cairo_move_to(dc, x + (align ? (w - t.x_advance) * .5 : 0), y + h / 2. + .34 * z);
  cairo_show_text(dc, text.c_str());
}
void asset(const char *file, int x, int y, int w) {
  auto img = cairo_image_surface_create_from_png(file);
  assert(!cairo_surface_status(img));
  cairo_save(dc);
  cairo_translate(dc, x, y);
  double factor = double(w) / cairo_image_surface_get_width(img);
  cairo_scale(dc, factor, factor);
  cairo_set_source_surface(dc, img, 0, 0);
  cairo_paint(dc);
  cairo_restore(dc);
  cairo_surface_destroy(img);
}
void drawIcon() { asset("icon.png", 24, 15, 48); }
U spent = 186300000;
void gauge() {
  asset("dial.png", 33, 125, 270);
  double a = (155 + 230 * double(spent) / limit) * 3.14159265 / 180;
  line(168, 260, int(168 + 93 * cos(a)), int(260 + 93 * sin(a)), 0x913115, 4);
  for (auto r : {12, 9, 4}) {
    color(r == 9 ? 0xcf9748 : 0x533117);
    cairo_arc(dc, 168, 260, r, 0, 6.284);
    cairo_fill(dc);
  }
}
bool alerts = true, autoLimit = false, monitor = true, checking = false, fw = true, ioerr = false,
     startHidden = false;
int errorETW = 0, lost = 0, interval = 60;
U threshold = 1000000, down = 4820000, up = 310000, history[100] = {};
map<S, U> rates;
map<S, S> peer;
map<S, Count> today;
S recent, selected;
set<S> quiet;
vector<S> rules, services = {L"svc:wuauserv", L"svc:DoSvc", L"svc:BITS", L"svc:DiagTrack"};
bool systemApp(S s) { return s == L"svchost.exe"; }
bool blocked(S) { return false; }
struct Probe {
  S name, addr, info;
  int ms;
  unsigned count, fail;
};
vector<Probe> probes;
#include "views.h"
int main() {
  for (auto ip : {L"192.168.1.1", L"10.0.0.1", L"1.1.1.1", L"192.168.1.1", L"192.0.2.5", L"94.140.14.14",
                  L"94.140.15.15", L"1.1.1.1", L"77.88.8.8"})
    probes.push_back({L"", ip, L"", 1 + int(probes.size()), 60, 0});
  probes[5].info = L"SERVFAIL";
  probes[5].ms = -1;
  probes[5].fail = 2;
  for (int i = 0; i < 100; i++)
    history[i] = 220000 + 5900000 * pow(fabs(sin(i * .095) * cos(i * .21)), 2) + rand() % 400000;
  history[99] = down + up;
  today = {{L"firefox.exe", {2075000000, 58100000, 775000}},
           {L"svchost.exe", {158200000, 28100000, 781000}},
           {L"OneDrive.exe", {175000000, 38200000, 0}}};
  rates = {{L"firefox.exe", 4760000}, {L"svchost.exe", 10000}, {L"OneDrive.exe", 360000}};
  for (bool ru : {false, true}) {
    russian = ru;
    recent = tr(L"Последняя проверка   •   16:49:51", L"Last check   •   16:49:51");
    for (tab = 0; tab < 5; tab++) {
      auto surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24, W * 2, H * 2);
      dc = cairo_create(surface);
      cairo_scale(dc, 2, 2);
      render();
      assert(!cairo_status(dc));
      set<int> ids;
      for (auto &b : buttons) {
        assert(ids.insert(b.id).second);
        assert(b.rect.left >= 0 && b.rect.right <= W && b.rect.top >= 0 && b.rect.bottom <= H);
        for (auto &r : buttons)
          if (b.id != r.id)
            assert(b.rect.right <= r.rect.left || r.rect.right <= b.rect.left || b.rect.bottom <= r.rect.top ||
                   r.rect.bottom <= b.rect.top);
      }
      assert(ids.count(70) && ids.count(5));
      if (tab == 4)
        assert(ids.count(71) && ids.count(74));
      auto name = string("../screenshots/") + (ru ? "ru-" : "en-") + to_string(tab) + ".png";
      assert(cairo_surface_write_to_png(surface, name.c_str()) == CAIRO_STATUS_SUCCESS);
      cairo_destroy(dc);
      cairo_surface_destroy(surface);
    }
  }
}
