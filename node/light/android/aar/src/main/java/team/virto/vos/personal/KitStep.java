// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

import android.widget.LinearLayout;

/**
 * The home and the recovery kit that the kit's screens start from ({@link RestoreScreen}, {@link
 * KitScreen}): shown as kept when this phone knows them, asked for when it does not. One is handed
 * from the screen that made it to a screen opened over it, so neither is entered twice.
 */
final class KitStep {
  /** The kit's kind: the one the user has, not one a restore makes. */
  byte kit = KitKind.PHRASE;

  private Home known;
  private boolean restoring;
  private boolean kitKnown;
  private String code = "";
  /** The home's code field, while this phone knows no home. */
  private Screen.HomeField field;

  /** This phone's status read: the home it knows, its restore's or its personal space's. */
  void read(PersonalStatus status) {
    boolean named =
        status.home != null && status.home.onions != null && status.home.onions.length > 0;
    known = named ? status.home : null;
    restoring = status.phase == Phase.RESTORING;
    if (status.kitKnown && (restoring || !kitKnown)) {
      // Read again, it replaces no choice made since, except by the kit a restore was opened with.
      kit = status.kit;
    }
    kitKnown = status.kitKnown;
  }

  /** The step's views, into {@code into} of {@code screen}. */
  void build(Screen screen, LinearLayout into) {
    into.addView(screen.heading("1. Your home and your kit"));
    if (known != null) {
      into.addView(
          screen.text("Home " + Words.shortHex(known.handle) + ": check it against your card."));
    } else {
      into.addView(
          screen.text("The home your kit's card names: check its handle against the card."));
      field = screen.new HomeField(into, code, text -> code = text);
    }
    // The kit a restore under way was opened with is the one its finish takes; any other kit's
    // kind is offered again, defaulted to the one this phone last knew.
    if (kitKnown && restoring) {
      into.addView(
          screen.text(
              "Your kit: "
                  + (kit == KitKind.SECURITY_KEY ? "your security key" : "your recovery phrase")));
    } else {
      into.addView(screen.text("The kit you have"));
      into.addView(new Screen.KitChoice(screen, kit, kind -> kit = kind).group);
    }
  }

  /** The home this phone knows; null when none. */
  Home known() {
    return known;
  }

  /** The home known or named, or null after saying why. */
  Home home() {
    return known != null ? known : field == null ? null : field.home();
  }

  /** A refusal said, a kit no space at {@code home} holds with the home's handle to check. */
  static void refused(PersonalActivity app, Home home, Refused refused) {
    if (refused.why == Why.NO_AGENT_FOR_KIT && home != null) {
      app.say("Not done: " + Words.noAgentForKit(home.handle) + ".");
      return;
    }
    app.refused(refused);
  }
}
