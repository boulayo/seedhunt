/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* fev_chain.inc - the inversion of fev52.h, included at its end. */

/* r = a^-1 in every lane (0 in a lane that is 0 mod p). The lanes are inverted together by Montgomery's trick: one scalar inversion
 * (sh_fe_inv, divsteps) and 3 (SH_FEV_LANES - 1) scalar products, a fraction of the time of an addition chain of 255 vector squarings,
 * whose products wait for each other. Out of line: called once per batch. */
static SH_UNUSED __attribute__((noinline)) SH_VABI void sh_fev_inv(sh_fev *r, const sh_fev *a)
{
    sh_fev c = *a;
    sh_fe e[SH_FEV_LANES], t[SH_FEV_LANES];
    sh_fev_normalize(&c);                                    /* sh_fev_get_lane wants canonical lanes */
    for (int l = 0; l < SH_FEV_LANES; l++) sh_fev_get_lane(&e[l], &c, l);
    if (SH_UNLIKELY(!sh_fe_inv_batch(e, t, SH_FEV_LANES)))
        for (int l = 0; l < SH_FEV_LANES; l++) sh_fe_inv(&e[l], &e[l]);
    for (int l = 0; l < SH_FEV_LANES; l++) sh_fev_set_lane(r, l, &e[l]);
}
