/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ui.c - the fixed report of a run (see ui.h). */
#include "ui.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#else
#include <sys/ioctl.h>
#include <unistd.h>
#endif

#define MAXLINES 40
#define MAXWIDTH 200                    /* columns; a line holds at most 4 bytes a column plus its marks */
#define LINEBYTES (4 * MAXWIDTH + 96)

static bool g_on, g_plain, g_hooked;
static int g_n, g_keep[MAXLINES], g_lastcols, g_lastrows;
static char g_line[MAXLINES][LINEBYTES];
#ifdef _WIN32
static DWORD g_oldmode;
#endif

static void size(int *cols, int *rows)
{
    *cols = 80; *rows = 24;
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
        *cols = info.srWindow.Right - info.srWindow.Left + 1;
        *rows = info.srWindow.Bottom - info.srWindow.Top + 1;
    }
#else
    struct winsize ws;
    if (!ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) && ws.ws_col > 0 && ws.ws_row > 0) { *cols = ws.ws_col; *rows = ws.ws_row; }
#endif
    if (*cols < 20) *cols = 20;
    if (*cols > MAXWIDTH) *cols = MAXWIDTH;
    if (*rows < 4) *rows = 4;
}

bool sh_ui_possible(void)
{
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &mode)) return false;      /* not a console: a file or a pipe */
    if (!SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) return false;   /* a console too old for the sequences */
    SetConsoleMode(h, mode);
    return true;
#else
    const char *term = getenv("TERM");
    return isatty(STDOUT_FILENO) && term && strcmp(term, "dumb");
#endif
}

bool sh_ui_active(void) { return g_on; }
bool sh_ui_plain(void) { return g_plain; }
int sh_ui_cols(void) { int c, r; size(&c, &r); return c; }

void sh_ui_leave(void)
{
    if (!g_on) return;
    g_on = false;
    fputs("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l", stdout);  /* colours off, wrapping on, cursor shown, the ordinary screen back */
    fflush(stdout);
#ifdef _WIN32
    SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), g_oldmode);
#endif
}

void sh_ui_enter(bool plain)
{
    if (g_on) return;
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!GetConsoleMode(h, &g_oldmode) || !SetConsoleMode(h, g_oldmode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) return;
#endif
    if (!g_hooked) { atexit(sh_ui_leave); g_hooked = true; }   /* whatever ends the program, the terminal gets its screen back */
    g_plain = plain || getenv("NO_COLOR") != NULL;
    g_on = true; g_lastcols = g_lastrows = 0;
    fflush(stdout);
    fputs("\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J", stdout);  /* the alternate screen, no cursor, no wrapping, empty */
    fflush(stdout);
}

void sh_ui_begin(void) { g_n = 0; }

void sh_ui_line(int keep, const char *fmt, ...)
{
    if (g_n >= MAXLINES) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_line[g_n], LINEBYTES, fmt, ap);
    va_end(ap);
    g_keep[g_n++] = keep;
}

void sh_ui_rule(int keep)
{
    if (g_n >= MAXLINES) return;
    char *o = g_line[g_n];
    o += sprintf(o, UI_D);
    for (int i = 0; i < MAXWIDTH; i++) o += sprintf(o, "%s", g_plain ? "-" : "\xe2\x94\x80");
    sprintf(o, UI_0);
    g_keep[g_n++] = keep;
}

void sh_ui_bar(char *out, int cells, double f)
{
    if (f < 0) f = 0;
    if (f > 1) f = 1;
    int full = (int)(f * cells + 0.5);
    char *o = out;
    o += sprintf(o, UI_G);
    for (int i = 0; i < cells; i++) {
        if (i == full) o += sprintf(o, UI_0 UI_D);
        o += sprintf(o, "%s", g_plain ? (i < full ? "#" : ".") : (i < full ? "\xe2\x96\x88" : "\xe2\x96\x91"));
    }
    sprintf(o, UI_0);
}

/* a line as the terminal gets it: marks become sequences, the text is cut to `cols` columns */
static size_t render(const char *s, int cols, char *out)
{
    static const char *const sgr[16] = { [1] = "\x1b[1m", [2] = "\x1b[2m", [3] = "\x1b[32m", [4] = "\x1b[33m", [15] = "\x1b[0m" };
    size_t n = 0;
    int used = 0;
    bool styled = false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20) {                                    /* a mark, or a control character that must not reach the terminal */
            if (*p < 16 && sgr[*p] && !g_plain) { n += (size_t)sprintf(out + n, "%s", sgr[*p]); styled = *p != 15; }
            continue;
        }
        int len = *p < 0x80 ? 1 : *p >> 5 == 6 ? 2 : *p >> 4 == 14 ? 3 : *p >> 3 == 30 ? 4 : 0;
        if (!len) continue;                                 /* a stray continuation byte */
        bool whole = true;
        for (int i = 1; i < len && whole; i++) whole = (p[i] & 0xc0) == 0x80;
        if (!whole) continue;
        unsigned cp = len == 1 ? *p : len == 2 ? (*p & 31u) << 6 | (p[1] & 63u) : len == 3 ? (*p & 15u) << 12 | (p[1] & 63u) << 6 | (p[2] & 63u) : 0x10000;
        int w = cp >= 0x300 && cp <= 0x36f ? 0 : 1;        /* combining accents sit on the letter before */
        if (g_plain && cp >= 0x80) { if (used + 1 > cols) break; out[n++] = '?'; used++; p += len - 1; continue; }
        if (used + w > cols) break;
        memcpy(out + n, p, (size_t)len);
        n += (size_t)len; used += w; p += len - 1;
    }
    if (styled) n += (size_t)sprintf(out + n, "\x1b[0m");
    return n;
}

void sh_ui_end(void)
{
    if (!g_on) return;
    int cols, rows;
    size(&cols, &rows);
    static char frame[MAXLINES * (LINEBYTES + 16) + 64];
    size_t n = 0;
    if (cols != g_lastcols || rows != g_lastrows) n += (size_t)sprintf(frame + n, "\x1b[2J");   /* a new size: start from an empty screen */
    g_lastcols = cols; g_lastrows = rows;
    n += (size_t)sprintf(frame + n, "\x1b[H");
    int shown = g_n, drop = 4;                              /* lines that do not fit: the least needed go first */
    while (shown > rows - 1 && --drop > 0) {
        shown = 0;
        for (int i = 0; i < g_n; i++) shown += g_keep[i] < drop;
    }
    if (drop == 4) drop = 99;
    else if (drop < 1) drop = 1;                           /* the lines that are always shown, as many as fit */
    for (int i = 0, row = 0; i < g_n && row < rows - 1; i++) {
        if (g_keep[i] >= drop) continue;
        n += render(g_line[i], cols - 1 < 110 ? cols - 1 : 110, frame + n);   /* the last column stays free: some terminals wrap when it is written */
        n += (size_t)sprintf(frame + n, "\x1b[K\r\n");
        row++;
    }
    n += (size_t)sprintf(frame + n, "\x1b[J");
    fwrite(frame, 1, n, stdout);
    fflush(stdout);
}
