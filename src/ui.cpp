#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ui.h"

#include <commdlg.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include "process.h"
#include "Guard.h"
#include "protect.h"

#pragma comment(lib, "comdlg32.lib")

namespace
{
const std::string kTargetExe = OBF("RobloxPlayerBeta.exe");
constexpr const char* kReset = "\x1b[0m";
constexpr const char* kBold = "\x1b[1m";

std::string fg(int r, int g, int b)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "\x1b[38;2;%d;%d;%dm", r, g, b);
    return buf;
}

std::string bg(int r, int g, int b)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "\x1b[48;2;%d;%d;%dm", r, g, b);
    return buf;
}

int cells(const std::string& s)
{
    int n = 0;
    for (unsigned char c : s)
        if ((c & 0xC0) != 0x80)
            ++n;
    return n;
}

std::string repeat_text(const char* s, int count)
{
    std::string out;
    for (int i = 0; i < count; ++i)
        out += s;
    return out;
}

std::string truncate_cells(const std::string& s, int max_cells)
{
    if (max_cells <= 0)
        return {};
    if (cells(s) <= max_cells)
        return s;
    std::string out;
    int n = 0;
    for (std::size_t i = 0; i < s.size();)
    {
        unsigned char c = static_cast<unsigned char>(s[i]);
        std::size_t len = 1;
        if ((c & 0xE0) == 0xC0)
            len = 2;
        else if ((c & 0xF0) == 0xE0)
            len = 3;
        else if ((c & 0xF8) == 0xF0)
            len = 4;
        if (n + 1 > max_cells - 1)
            break;
        out.append(s, i, len);
        ++n;
        i += len;
    }
    out += "…";
    return out;
}

std::string to_utf8(const std::wstring& w)
{
    if (w.empty())
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0)
        return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string trim_input(std::string s)
{
    auto is_space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && is_space(static_cast<unsigned char>(s.front())))
        s.erase(s.begin());
    while (!s.empty() && is_space(static_cast<unsigned char>(s.back())))
        s.pop_back();
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        s = s.substr(1, s.size() - 2);
    return s;
}

std::filesystem::path resolve_dll_path(const std::string& name)
{
    std::error_code ec;
    std::filesystem::path input(name);
    if (input.is_absolute())
        return input;
    return std::filesystem::current_path(ec) / input;
}

bool dll_file_exists(const std::string& name)
{
    if (name.empty())
        return false;
    std::error_code ec;
    auto path = resolve_dll_path(name);
    return std::filesystem::exists(path, ec) && !ec && std::filesystem::is_regular_file(path, ec);
}

std::size_t prev_codepoint(const std::string& s, std::size_t pos)
{
    if (pos == 0)
        return 0;
    --pos;
    while (pos > 0 && (static_cast<unsigned char>(s[pos]) & 0xC0) == 0x80)
        --pos;
    return pos;
}

std::size_t next_codepoint(const std::string& s, std::size_t pos)
{
    if (pos >= s.size())
        return s.size();
    ++pos;
    while (pos < s.size() && (static_cast<unsigned char>(s[pos]) & 0xC0) == 0x80)
        ++pos;
    return pos;
}

bool clipboard_text(std::string& out)
{
    if (!OpenClipboard(nullptr))
        return false;
    HANDLE data = GetClipboardData(CF_UNICODETEXT);
    bool ok = false;
    if (data)
    {
        if (const wchar_t* text = static_cast<const wchar_t*>(GlobalLock(data)))
        {
            out = to_utf8(text);
            GlobalUnlock(data);
            ok = !out.empty();
        }
    }
    CloseClipboard();
    return ok;
}

bool browse_for_dll(HWND owner, std::string& out)
{
    wchar_t file[MAX_PATH]{};
    wchar_t initialDir[MAX_PATH]{};
    std::error_code ec;
    auto cwd = std::filesystem::current_path(ec).wstring();
    if (!ec && cwd.size() < MAX_PATH)
        wcscpy_s(initialDir, cwd.c_str());

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"DLL files (*.dll)\0*.dll\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrInitialDir = initialDir[0] ? initialDir : nullptr;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;

    if (!GetOpenFileNameW(&ofn))
        return false;

    std::string utf8 = to_utf8(file);
    if (utf8.empty())
        return false;
    out = utf8;
    return true;
}

struct ConsoleSession
{
    HANDLE in = nullptr;
    HANDLE out = nullptr;
    DWORD inMode = 0;
    DWORD outMode = 0;
    bool active = false;

    static ConsoleSession* g_active;
    static BOOL WINAPI ctrl_handler(DWORD ctrlType)
    {
        if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT)
        {
            if (g_active)
                g_active->restore(true);
            ExitProcess(0);
        }
        return FALSE;
    }

    bool init()
    {
        in = GetStdHandle(STD_INPUT_HANDLE);
        out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (in == INVALID_HANDLE_VALUE || out == INVALID_HANDLE_VALUE || !in || !out)
            return false;
        if (!GetConsoleMode(in, &inMode) || !GetConsoleMode(out, &outMode))
            return false;

        SetConsoleOutputCP(CP_UTF8);
        SetConsoleTitleA(orion::random_title().c_str());

        DWORD newOut = outMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        SetConsoleMode(out, newOut);

        DWORD newIn = inMode;
        newIn &= ~ENABLE_QUICK_EDIT_MODE;
        newIn |= ENABLE_EXTENDED_FLAGS | ENABLE_MOUSE_INPUT | ENABLE_WINDOW_INPUT;
        newIn &= ~ENABLE_VIRTUAL_TERMINAL_INPUT;
        SetConsoleMode(in, newIn);

        FlushConsoleInputBuffer(in);
        g_active = this;
        SetConsoleCtrlHandler(ctrl_handler, TRUE);
        active = true;
        write("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
        return true;
    }

    void write(const std::string& s)
    {
        if (!out)
            return;
        const char* p = s.data();
        std::size_t left = s.size();
        while (left > 0)
        {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(left, 16384));
            DWORD written = 0;
            if (!WriteConsoleA(out, p, chunk, &written, nullptr) || written == 0)
                break;
            p += written;
            left -= written;
        }
    }

    void restore(bool fromHandler = false)
    {
        if (!active)
            return;
        active = false;
        if (out)
        {
            const char* seq = "\x1b[0m\x1b[?25h\x1b[?1049l";
            DWORD written = 0;
            WriteConsoleA(out, seq, static_cast<DWORD>(std::strlen(seq)), &written, nullptr);
            SetConsoleMode(out, outMode);
        }
        if (in)
            SetConsoleMode(in, inMode);
        if (!fromHandler)
            SetConsoleCtrlHandler(ctrl_handler, FALSE);
        g_active = nullptr;
    }

    ~ConsoleSession()
    {
        restore();
    }
};

ConsoleSession* ConsoleSession::g_active = nullptr;

struct LineBuilder
{
    std::string out;
    int col = 0;

    void raw(const std::string& s)
    {
        out += s;
    }

    void styled(const std::string& text, const std::string& style)
    {
        out += style;
        out += text;
        out += kReset;
        col += cells(text);
    }

    void text(const std::string& text, const std::string& color)
    {
        styled(text, color);
    }

    void pad(int n)
    {
        if (n > 0)
        {
            out.append(static_cast<std::size_t>(n), ' ');
            col += n;
        }
    }
};

enum HitArea
{
    HitNone = 0,
    HitRefresh,
    HitInput,
    HitBrowse,
    HitClear,
    HitInject,
};

struct HitTarget
{
    int area = HitNone;
    int row = 0;
    int x1 = 0;
    int x2 = 0;
};

struct UiModel
{
    int cols = 100;
    int rows = 30;
    std::string dll = OBF("Module.dll");
    std::size_t cursor = 9;
    bool input_focused = true;
    int hover_area = HitNone;
    DWORD pid = 0;
    bool busy = false;
    bool has_result = false;
    bool result_ok = false;
    std::string status;
    std::vector<std::string> logs;
    int spinner = 0;
};

struct Frame
{
    std::string ansi;
    std::vector<HitTarget> hits;
};

Frame build_frame(const UiModel& m)
{
    Frame frame;
    int width = std::min(76, std::max(64, m.cols - 4));
    if (m.cols < 66)
        width = std::max(40, m.cols - 2);
    int inner = width - 2;
    int margin = std::max(0, (m.cols - width) / 2);
    bool compact = m.rows < 24;

    const std::string accent = fg(176, 138, 255);
    const std::string accent2 = fg(104, 190, 255);
    const std::string green = fg(120, 225, 165);
    const std::string red = fg(255, 120, 130);
    const std::string yellow = fg(255, 205, 120);
    const std::string white = fg(238, 238, 245);
    const std::string dim = fg(112, 112, 128);
    const std::string borderColor = fg(74, 79, 108);
    const std::string titleColor = fg(176, 138, 255);
    const std::string marginStr(static_cast<std::size_t>(margin), ' ');

    std::vector<std::string> lines;
    std::vector<HitTarget> hits;

    auto add_line = [&](const std::string& s) { lines.push_back(marginStr + s); };

    auto add_box_top = [&](const char* title)
    {
        LineBuilder lb;
        lb.styled("╭─ ", borderColor);
        lb.styled(title, titleColor + kBold);
        lb.styled(" ", borderColor);
        int used = lb.col;
        int fill = std::max(0, width - used - 1);
        lb.styled(repeat_text("─", fill), borderColor);
        lb.styled("╮", borderColor);
        lines.push_back(marginStr + lb.out);
    };

    auto add_box_bottom = [&]()
    {
        LineBuilder lb;
        lb.styled("╰", borderColor);
        lb.styled(repeat_text("─", std::max(0, inner)), borderColor);
        lb.styled("╯", borderColor);
        lines.push_back(marginStr + lb.out);
    };

    auto add_box_row = [&](const std::function<void(LineBuilder&, int)>& fn)
    {
        int row_rel = static_cast<int>(lines.size());
        LineBuilder lb;
        lb.styled("│", borderColor);
        fn(lb, row_rel);
        int max_col = 1 + inner;
        if (lb.col < max_col)
            lb.pad(max_col - lb.col);
        lb.styled("│", borderColor);
        lines.push_back(marginStr + lb.out);
    };

    auto register_hit = [&](int area, int row_rel, int start_col, int width_cells)
    {
        hits.push_back(HitTarget{ area, row_rel, margin + start_col, margin + start_col + width_cells });
    };

    if (!compact)
    {
        static const char* logo[5] = {
            "  ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗",
            "  ██╔══██╗██╔══██╗██║██╔═══██╗████╗  ██║",
            "  ██║  ██║██████╔╝██║██║   ██║██╔██╗ ██║",
            "  ██║  ██║██╔══██╗██║██║   ██║██║╚██╗██║",
            "  ╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║",
        };
        add_line("");
        for (int i = 0; i < 5; ++i)
        {
            float t = i / 4.0f;
            int r = static_cast<int>(176 + (104 - 176) * t);
            int g = static_cast<int>(138 + (190 - 138) * t);
            int b = static_cast<int>(255 + (255 - 255) * t);
            LineBuilder lb;
            lb.raw(fg(r, g, b) + kBold);
            lb.raw(logo[i]);
            lb.raw(kReset);
            lb.col += cells(logo[i]);
            lines.push_back(marginStr + lb.out);
        }
        LineBuilder sub;
        sub.text(OBF("  Native Roblox client loader"), dim);
        sub.text("  •  ", dim);
        sub.text("v1.2", accent2 + kBold);
        sub.text("  •  ", dim);
        sub.text(OBF("target 0.751.0.7511608"), dim);
        lines.push_back(marginStr + sub.out);
        add_line("");
    }
    else
    {
        LineBuilder title;
        title.text(OBF("  ORION"), accent + kBold);
        title.text(OBF("  INJECTOR"), accent2 + kBold);
        title.text("  v1.2", dim);
        lines.push_back(marginStr + title.out);
        add_line("");
    }

    // Target panel.
    add_box_top("TARGET");
    add_box_row([&](LineBuilder& lb, int row_rel)
    {
        bool found = m.pid != 0;
        lb.styled("  ● ", found ? green : red);
        lb.styled(kTargetExe, white + kBold);
        std::string pidText = found ? ("PID " + std::to_string(m.pid)) : "not running";
        std::string refreshText = "[ ↻ Refresh ]";
        int leftCols = lb.col;
        int rightCols = cells(pidText) + 3 + cells(refreshText) + 2;
        int gap = std::max(1, inner - leftCols - rightCols);
        lb.pad(gap);
        lb.styled(pidText, found ? dim : red);
        lb.pad(3);
        int start = lb.col;
        bool hover = !m.busy && m.hover_area == HitRefresh;
        std::string style = hover ? (bg(60, 68, 104) + fg(255, 255, 255) + kBold)
                                  : (bg(32, 36, 54) + fg(214, 218, 235));
        lb.styled(refreshText, style);
        register_hit(HitRefresh, row_rel, start, cells(refreshText));
    });
    add_box_bottom();

    add_line("");

    // Module DLL panel.
    add_box_top("MODULE DLL");
    const std::string browseText = "[ Browse… ]";
    const std::string clearText = "[ Clear ]";
    const std::string label = "  DLL  ";
    int fieldWidth = std::max(12, inner - cells(label) - 1 - cells(browseText) - 1 - cells(clearText) - 2);
    add_box_row([&](LineBuilder& lb, int row_rel)
    {
        lb.styled(label, accent + kBold);
        int fieldStart = lb.col;
        // Input field.
        bool focused = m.input_focused && !m.busy;
        std::string baseStyle = (focused ? bg(28, 32, 50) : bg(20, 22, 34)) + fg(238, 238, 245);
        std::string fieldText = m.dll;
        std::size_t cursor = std::min(m.cursor, fieldText.size());
        std::string visible;
        std::size_t startIdx = 0;
        if (static_cast<int>(cells(fieldText)) > fieldWidth - 1)
        {
            while (startIdx < fieldText.size() && static_cast<int>(cells(fieldText.substr(startIdx))) > fieldWidth - 1)
                startIdx = next_codepoint(fieldText, startIdx);
            visible = fieldText.substr(startIdx);
        }
        else
        {
            visible = fieldText;
        }
        std::size_t localCursor = cursor > startIdx ? cursor - startIdx : 0;
        if (localCursor > visible.size())
            localCursor = visible.size();
        LineBuilder fb;
        fb.raw(baseStyle);
        if (visible.empty() && !focused)
        {
            std::string placeholder = OBF("Module.dll");
            fb.raw(fg(88, 92, 110) + placeholder + kReset + baseStyle);
            fb.col += cells(placeholder);
        }
        else
        {
            if (focused)
            {
                std::string before = visible.substr(0, localCursor);
                fb.raw(before);
                fb.col += cells(before);
                std::string cursorChar = localCursor < visible.size()
                    ? visible.substr(localCursor, next_codepoint(visible, localCursor) - localCursor)
                    : " ";
                fb.raw(bg(176, 138, 255) + fg(12, 13, 22) + kBold + cursorChar + kReset + baseStyle);
                fb.col += cells(cursorChar);
                std::string after = localCursor < visible.size() ? visible.substr(next_codepoint(visible, localCursor)) : "";
                fb.raw(after);
                fb.col += cells(after);
            }
            else
            {
                fb.raw(visible);
                fb.col += cells(visible);
            }
        }
        int fill = std::max(0, fieldWidth - fb.col);
        fb.raw(std::string(static_cast<std::size_t>(fill), ' '));
        fb.raw(kReset);
        lb.raw(fb.out);
        lb.col += fieldWidth;
        register_hit(HitInput, row_rel, fieldStart, fieldWidth);
        lb.pad(1);

        int browseStart = lb.col;
        bool browseHover = !m.busy && m.hover_area == HitBrowse;
        lb.styled(browseText, browseHover ? (bg(60, 68, 104) + fg(255, 255, 255) + kBold)
                                          : (bg(32, 36, 54) + fg(214, 218, 235)));
        register_hit(HitBrowse, row_rel, browseStart, cells(browseText));
        lb.pad(1);
        int clearStart = lb.col;
        bool clearHover = !m.busy && m.hover_area == HitClear;
        lb.styled(clearText, clearHover ? (bg(84, 44, 54) + fg(255, 190, 196) + kBold)
                                        : (bg(32, 36, 54) + fg(214, 218, 235)));
        register_hit(HitClear, row_rel, clearStart, cells(clearText));
        lb.pad(2);
    });
    add_box_row([&](LineBuilder& lb, int)
    {
        lb.text("  Enter a DLL name or full path, then inject.", dim);
        bool exists = dll_file_exists(trim_input(m.dll));
        bool empty = trim_input(m.dll).empty();
        std::string status = empty ? "waiting for DLL" : (exists ? "● file found" : "○ file not found");
        std::string style = empty ? dim : (exists ? green : yellow);
        int leftCols = lb.col;
        int rightCols = cells(status) + 2;
        int gap = inner - leftCols - rightCols;
        lb.pad(std::max(1, gap));
        lb.text(status, style);
        lb.pad(2);
    });
    add_box_bottom();

    add_line("");

    // Console / action panel.
    add_box_top("CONSOLE");
    add_box_row([&](LineBuilder& lb, int row_rel)
    {
        static const char* spinnerFrames[] = { "|", "/", "-", "\\" };
        std::string injectText;
        if (m.busy)
        {
            std::string spin = spinnerFrames[m.spinner % 4];
            injectText = "[ " + spin + " INJECT ]";
        }
        else
        {
            injectText = "[   INJECT   ]";
        }
        int start = lb.col;
        bool focusInject = !m.input_focused;
        bool hover = !m.busy && (m.hover_area == HitInject || focusInject);
        std::string style;
        if (m.busy)
            style = bg(70, 62, 42) + fg(255, 205, 120) + kBold;
        else if (hover)
            style = bg(120, 225, 165) + fg(12, 16, 20) + kBold;
        else
            style = bg(76, 155, 118) + fg(10, 16, 14) + kBold;
        lb.styled(injectText, style);
        register_hit(HitInject, row_rel, start, cells(injectText));
        lb.pad(2);

        std::string statusText;
        std::string statusColor = dim;
        if (m.busy)
        {
            statusText = m.status.empty() ? "Injecting..." : m.status;
            statusColor = yellow;
        }
        else if (m.has_result)
        {
            if (m.result_ok)
            {
                statusText = m.status.empty() ? "Injection complete" : m.status;
                statusColor = green;
            }
            else
            {
                statusText = m.status.empty() ? "Injection failed" : m.status;
                statusColor = red;
            }
        }
        else
        {
            statusText = "Ready to inject";
            statusColor = white;
        }
        int maxStatus = std::max(4, inner - lb.col - 1);
        lb.text(truncate_cells(statusText, maxStatus), statusColor);
        lb.pad(2);
    });

    int logLines = compact ? 2 : 3;
    for (int i = 0; i < logLines; ++i)
    {
        add_box_row([&](LineBuilder& lb, int)
        {
            if (i >= static_cast<int>(m.logs.size()))
            {
                if (i == 0 && m.logs.empty())
                {
                    lb.text("  Ready. Choose a DLL and click INJECT.", dim);
                    lb.pad(2);
                }
                return;
            }
            const std::string& line = m.logs[m.logs.size() - 1 - (static_cast<std::size_t>(i))];
            std::string lower = line;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            std::string color = dim;
            if (lower.find("could not") != std::string::npos || lower.find("failed") != std::string::npos ||
                lower.find("error") != std::string::npos || lower.find("not running") != std::string::npos)
                color = red;
            else if (lower.find("loaded") != std::string::npos || lower.find("complete") != std::string::npos ||
                     lower.find("patches") != std::string::npos)
                color = green;
            else
                color = white;
            lb.text("  › ", accent);
            int maxText = std::max(4, inner - lb.col - 2);
            lb.text(truncate_cells(line, maxText), color);
            lb.pad(2);
        });
    }
    add_box_bottom();

    // Footer.
    {
        LineBuilder lb;
        if (m.busy)
        {
            lb.text("  Injecting — please wait…", yellow);
        }
        else
        {
            lb.text("  TAB", white + kBold);
            lb.text(" focus  ", dim);
            lb.text("•", dim);
            lb.text("  ENTER", white + kBold);
            lb.text(" inject  ", dim);
            lb.text("•", dim);
            lb.text("  Ctrl+V", white + kBold);
            lb.text(" paste  ", dim);
            lb.text("•", dim);
            lb.text("  ESC", white + kBold);
            lb.text(" exit", dim);
        }
        lines.push_back(marginStr + lb.out);
    }

    int total = static_cast<int>(lines.size());
    int top = (m.rows > total) ? std::min((m.rows - total) / 2, 10) : 0;
    for (auto& h : hits)
        h.row += top;

    std::string out;
    out += "\x1b[?2026h\x1b[2J\x1b[H";
    if (top > 0)
    {
        char move[32];
        std::snprintf(move, sizeof(move), "\x1b[%d;1H", top + 1);
        out += move;
    }
    for (std::size_t i = 0; i < lines.size(); ++i)
    {
        if (i)
            out += "\r\n";
        out += lines[i];
        out += "\x1b[0m\x1b[K";
    }
    out += "\x1b[?2026l";
    frame.ansi = out;
    frame.hits = std::move(hits);
    return frame;
}

int hit_at(const std::vector<HitTarget>& hits, int x, int y)
{
    for (const auto& h : hits)
    {
        if (y == h.row && x >= h.x1 && x < h.x2)
            return h.area;
    }
    return HitNone;
}

struct SharedState
{
    std::mutex mutex;
    bool busy = false;
    bool has_result = false;
    bool result_ok = false;
    std::string status;
    std::string error;
    std::vector<std::string> logs;
};

struct WorkerContext
{
    SharedState* shared = nullptr;
    const InjectFn* inject = nullptr;
    std::string dll;
};

DWORD WINAPI worker_proc(LPVOID param)
{
    auto* ctx = static_cast<WorkerContext*>(param);
    auto log = [&](const std::string& line)
    {
        std::lock_guard<std::mutex> lk(ctx->shared->mutex);
        ctx->shared->logs.push_back(line);
        if (ctx->shared->logs.size() > 64)
            ctx->shared->logs.erase(ctx->shared->logs.begin());
    };
    InjectionResult result = (*ctx->inject)(ctx->dll, log);
    {
        std::lock_guard<std::mutex> lk(ctx->shared->mutex);
        ctx->shared->busy = false;
        ctx->shared->has_result = true;
        ctx->shared->result_ok = result.ok;
        ctx->shared->status = result.ok ? "Injection complete" : (result.error.empty() ? "Injection failed" : result.error);
        if (!result.ok && !result.error.empty())
            ctx->shared->logs.push_back(result.error);
        if (result.ok)
            ctx->shared->logs.push_back("Module loaded: " + ctx->dll);
    }
    delete ctx;
    return 0;
}

} // namespace

int run_console_ui(const std::string& default_dll, const InjectFn& inject)
{
    ConsoleSession session;
    if (!session.init())
        return 1;

    SharedState shared;
    std::string dll = default_dll.empty() ? OBF("Module.dll") : default_dll;
    std::size_t cursor = dll.size();
    bool input_focused = true;
    int hover_area = HitNone;
    bool dirty = true;
    DWORD pid = find_process(kTargetExe.c_str());
    std::vector<HitTarget> hits;
    HANDLE worker = nullptr;
    int spinner = 0;
    auto last_spin = std::chrono::steady_clock::now();
    bool mouse_down = false;

    if (pid)
        shared.logs.push_back("Target found: " + kTargetExe + " (" + std::to_string(pid) + ")");
    else
        shared.logs.push_back(kTargetExe + " is not running");

    auto start_inject = [&]()
    {
        std::string chosen;
        {
            std::lock_guard<std::mutex> lk(shared.mutex);
            if (shared.busy)
                return;
            chosen = trim_input(dll);
            if (chosen.empty())
            {
                shared.has_result = true;
                shared.result_ok = false;
                shared.status = "Enter a DLL name first";
                shared.logs.push_back("DLL path is empty");
                return;
            }
            if (!dll_file_exists(chosen))
            {
                shared.has_result = true;
                shared.result_ok = false;
                shared.status = "DLL not found: " + chosen;
                shared.logs.push_back("DLL not found: " + chosen);
                return;
            }
        }
        if (worker)
        {
            WaitForSingleObject(worker, INFINITE);
            CloseHandle(worker);
            worker = nullptr;
        }
        {
            std::lock_guard<std::mutex> lk(shared.mutex);
            shared.busy = true;
            shared.has_result = false;
            shared.result_ok = false;
            shared.status = "Injecting " + chosen + "...";
            shared.error.clear();
            shared.logs.clear();
            shared.logs.push_back("Starting injection: " + chosen);
        }
        pid = find_process(kTargetExe.c_str());
        std::string guard_line;
        if (pid)
        {
            try
            {
                const int hooked = yahooishere::hookcevery1(pid, GetCurrentProcessId());
                guard_line = "Guard: " + std::to_string(hooked) + " processes hooked";
            }
            catch (...)
            {
                guard_line = "Guard failed";
            }
        }
        else
        {
            guard_line = "Guard skipped: " + kTargetExe + " is not running";
        }
        {
            std::lock_guard<std::mutex> lk(shared.mutex);
            shared.logs.push_back(guard_line);
        }
        auto* ctx = new WorkerContext{ &shared, &inject, chosen };
        worker = CreateThread(nullptr, 0, worker_proc, ctx, 0, nullptr);
        if (!worker)
        {
            delete ctx;
            std::lock_guard<std::mutex> lk(shared.mutex);
            shared.busy = false;
            shared.has_result = true;
            shared.result_ok = false;
            shared.status = "Could not start injection thread";
            shared.logs.push_back("Could not start injection thread");
        }
    };

    while (true)
    {
        if (worker && WaitForSingleObject(worker, 0) == WAIT_OBJECT_0)
        {
            CloseHandle(worker);
            worker = nullptr;
        }
        // Snapshot shared state for rendering.
        bool busy = false;
        bool has_result = false;
        bool result_ok = false;
        std::string status;
        std::vector<std::string> logs;
        {
            std::lock_guard<std::mutex> lk(shared.mutex);
            busy = shared.busy;
            has_result = shared.has_result;
            result_ok = shared.result_ok;
            status = shared.status;
            logs = shared.logs;
        }

        CONSOLE_SCREEN_BUFFER_INFO csbi{};
        if (GetConsoleScreenBufferInfo(session.out, &csbi))
        {
            int cols = csbi.srWindow.Right - csbi.srWindow.Left + 1;
            int rows = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
            UiModel model;
            model.cols = cols;
            model.rows = rows;
            model.dll = dll;
            model.cursor = cursor;
            model.input_focused = input_focused;
            model.hover_area = hover_area;
            model.pid = pid;
            model.busy = busy;
            model.has_result = has_result;
            model.result_ok = result_ok;
            model.status = status;
            model.logs = std::move(logs);
            model.spinner = spinner;
            Frame frameData = build_frame(model);
            hits = std::move(frameData.hits);
            session.write(frameData.ansi);
            dirty = false;
        }

        if (busy)
        {
            auto now = std::chrono::steady_clock::now();
            if (now - last_spin >= std::chrono::milliseconds(90))
            {
                last_spin = now;
                ++spinner;
                dirty = true;
            }
        }

        HANDLE in = session.in;
        DWORD waitMs = busy ? 25 : 80;
        DWORD wait = WaitForSingleObject(in, dirty ? 0 : waitMs);
        if (wait != WAIT_OBJECT_0)
            continue;

        INPUT_RECORD records[64];
        DWORD read = 0;
        if (!ReadConsoleInputW(in, records, 64, &read))
            break;

        for (DWORD i = 0; i < read; ++i)
        {
            const INPUT_RECORD& rec = records[i];
            if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT)
            {
                dirty = true;
                continue;
            }
            if (rec.EventType == MOUSE_EVENT)
            {
                const MOUSE_EVENT_RECORD& me = rec.Event.MouseEvent;
                if (me.dwEventFlags == MOUSE_MOVED || me.dwEventFlags == 0)
                {
                    int area = hit_at(hits, me.dwMousePosition.X, me.dwMousePosition.Y);
                    if (area != hover_area)
                    {
                        hover_area = area;
                        dirty = true;
                    }
                }
                if (me.dwEventFlags == 0)
                {
                    bool pressed = (me.dwButtonState & FROM_LEFT_1ST_BUTTON_PRESSED) != 0;
                    if (pressed && !mouse_down)
                    {
                        mouse_down = true;
                        int area = hit_at(hits, me.dwMousePosition.X, me.dwMousePosition.Y);
                        if (area == HitInput)
                        {
                            input_focused = true;
                            cursor = dll.size();
                            dirty = true;
                        }
                        else if (area == HitBrowse && !busy)
                        {
                            std::string chosen;
                            if (browse_for_dll(GetConsoleWindow(), chosen))
                            {
                                dll = chosen;
                                cursor = dll.size();
                                input_focused = true;
                                dirty = true;
                            }
                        }
                        else if (area == HitClear && !busy)
                        {
                            dll.clear();
                            cursor = 0;
                            input_focused = true;
                            dirty = true;
                        }
                        else if (area == HitRefresh && !busy)
                        {
                            pid = find_process(kTargetExe.c_str());
                            input_focused = true;
                            std::lock_guard<std::mutex> lk(shared.mutex);
                            shared.logs.push_back(pid ? ("Target found: " + kTargetExe + " (" + std::to_string(pid) + ")")
                                                      : (kTargetExe + " is not running"));
                            dirty = true;
                        }
                        else if (area == HitInject && !busy)
                        {
                            start_inject();
                            dirty = true;
                        }
                    }
                    else if (!pressed && mouse_down)
                    {
                        mouse_down = false;
                        dirty = true;
                    }
                }
                continue;
            }
            if (rec.EventType != KEY_EVENT)
                continue;
            const KEY_EVENT_RECORD& ke = rec.Event.KeyEvent;
            if (!ke.bKeyDown)
                continue;

            bool ctrl = (ke.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
            WORD vk = ke.wVirtualKeyCode;
            wchar_t ch = ke.uChar.UnicodeChar;

            if (vk == VK_ESCAPE)
            {
                if (!busy)
                    goto done;
                continue;
            }
            if (busy)
                continue;

            if (vk == VK_RETURN)
            {
                start_inject();
                dirty = true;
                continue;
            }
            if (vk == VK_TAB)
            {
                input_focused = !input_focused;
                dirty = true;
                continue;
            }
            if (vk == VK_F5 || (ctrl && vk == 'R'))
            {
                pid = find_process(kTargetExe.c_str());
                std::lock_guard<std::mutex> lk(shared.mutex);
                shared.logs.push_back(pid ? ("Target found: " + kTargetExe + " (" + std::to_string(pid) + ")")
                                          : (kTargetExe + " is not running"));
                dirty = true;
                continue;
            }
            if (ctrl && vk == 'V')
            {
                std::string pasted;
                if (clipboard_text(pasted))
                {
                    pasted = trim_input(pasted);
                    if (!pasted.empty())
                    {
                        dll.insert(cursor, pasted);
                        cursor += pasted.size();
                        dirty = true;
                    }
                }
                continue;
            }
            if (ctrl && vk == 'A')
            {
                // Move cursor to the beginning for convenience.
                cursor = 0;
                input_focused = true;
                dirty = true;
                continue;
            }
            if (!input_focused)
                continue;

            if (vk == VK_BACK)
            {
                if (cursor > 0)
                {
                    std::size_t prev = prev_codepoint(dll, cursor);
                    dll.erase(prev, cursor - prev);
                    cursor = prev;
                    dirty = true;
                }
                continue;
            }
            if (vk == VK_DELETE)
            {
                if (cursor < dll.size())
                {
                    std::size_t next = next_codepoint(dll, cursor);
                    dll.erase(cursor, next - cursor);
                    dirty = true;
                }
                continue;
            }
            if (vk == VK_LEFT)
            {
                cursor = prev_codepoint(dll, cursor);
                dirty = true;
                continue;
            }
            if (vk == VK_RIGHT)
            {
                cursor = next_codepoint(dll, cursor);
                dirty = true;
                continue;
            }
            if (vk == VK_HOME)
            {
                cursor = 0;
                dirty = true;
                continue;
            }
            if (vk == VK_END)
            {
                cursor = dll.size();
                dirty = true;
                continue;
            }
            if (ch >= 0x20 && ch != 0x7F)
            {
                wchar_t wbuf[2] = { ch, 0 };
                std::string utf8 = to_utf8(std::wstring(wbuf));
                if (!utf8.empty())
                {
                    dll.insert(cursor, utf8);
                    cursor += utf8.size();
                    dirty = true;
                }
            }
        }
    }

done:
    if (worker)
    {
        WaitForSingleObject(worker, INFINITE);
        CloseHandle(worker);
    }
    session.restore();
    return 0;
}
