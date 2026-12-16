/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ui.h - the fixed report of a run: a few lines drawn again and again in the same place.
 *
 * It lives on the alternate screen of the terminal (what was there before comes back when it is left) and every frame is
 * drawn whole from the top left corner, each line cut to the width the window has at that moment and cleared to its
 * end, with line wrapping switched off.  So nothing depends on where the cursor was left: a window that is resized,
 * narrow or short, shows a correct report at the next frame.  Where the output is not a terminal (a file, a pipe, a
 * test) there is no fixed report and the caller prints lines as before. */
#ifndef SH_UI_H
#define SH_UI_H

#include <stdbool.h>

/* marks inside the text of a line: they take no room and are dropped in plain mode */
#define UI_B "\x01"                     /* bold */
#define UI_D "\x02"                     /* dim */
#define UI_G "\x03"                     /* green */
#define UI_Y "\x04"                     /* yellow */
#define UI_0 "\x0f"                     /* back to normal */

bool sh_ui_possible(void);             /* stdout is a terminal that understands the sequences (on Windows they are switched on) */
void sh_ui_enter(bool plain);          /* plain: ASCII only, no colours */
void sh_ui_leave(void);                /* back to the ordinary screen; safe to call twice, also called at exit */
bool sh_ui_active(void);
bool sh_ui_plain(void);
int sh_ui_cols(void);                  /* the width of the window now (80 when it cannot be asked) */

void sh_ui_begin(void);                /* a new frame */
/* one line of the frame.  keep: 0 = always shown; 1, 2, 3 = dropped, highest first, when the window is too short */
void sh_ui_line(int keep, const char *fmt, ...)
#if defined(__MINGW32__)
    __attribute__((format(gnu_printf, 2, 3)))
#elif defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
void sh_ui_rule(int keep);             /* a horizontal line across the report */
void sh_ui_end(void);                  /* draw it */
/* a bar of `cells` cells filled to the fraction f, written to out (room for 4 * cells + 16 bytes) */
void sh_ui_bar(char *out, int cells, double f);

#endif
