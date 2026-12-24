// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

/**
 * The personal space's screens, told by `:vos` (`IVosPersonal.watch`) of each background pass done.
 */
oneway interface IVosWatcher {
    /** A pass of the personal space's sync ended: the status it changed is read again. */
    void passed();
}
