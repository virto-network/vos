// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

import android.widget.LinearLayout;

/**
 * The device set read with the recovery kit, from any install: a phone removed by it (its removal
 * matures after the kit's delay, and that phone's background sync cannot veto it) and a contest
 * resolved, at once. Opened for a contest only the kit resolves, or over a {@link RestoreScreen}
 * for a lost phone left on, which answers every restore; it then goes on in that screen's sitting.
 */
final class KitScreen extends Screen {
  private final KitStep step;
  /** Whether the kit's sitting is this screen's own, closed with it. */
  private final boolean own;

  private boolean known;
  private KitView view;

  /** Opened by itself, for a sitting of its own. */
  KitScreen(PersonalActivity app) {
    this(app, new KitStep(), true);
  }

  /** Opened over the restore that {@code step} is the first step of. */
  KitScreen(PersonalActivity app, KitStep step) {
    this(app, step, false);
  }

  private KitScreen(PersonalActivity app, KitStep step, boolean own) {
    super(app);
    this.step = step;
    this.own = own;
  }

  @Override
  String title() {
    return "Your recovery kit";
  }

  @Override
  void shown() {
    app.holdKit();
    app.read(
        (personal, prompts, refused) -> personal.status(refused),
        status -> {
          step.read(status);
          known = true;
          redraw();
        },
        refused -> redraw());
  }

  @Override
  void started() {
    // Back from the background, the sitting is opened anew: the kit is entered again.
    app.holdKit();
  }

  @Override
  void resumed() {
    // Back on the screen, its times are said as they are now.
    redraw();
  }

  @Override
  void closed() {
    if (own) {
      app.forgetKit();
    }
  }

  @Override
  void build(LinearLayout into) {
    if (!known) {
      into.addView(text("Reading…"));
      return;
    }
    into.addView(
        text(
            "Your kit reads your devices and resolves what they cannot: enter it once here."));
    step.build(this, into);
    into.addView(heading("2. Your devices, read with the kit"));
    if (view == null) {
      into.addView(button("Read the devices with the kit", v -> read()));
      return;
    }
    for (Device device : view.devices) {
      into.addView(
          text(
              device.label
                  + ": "
                  + Words.standing(device.standing)
                  // Its standing says it when it is removed.
                  + (device.removed && device.standing != Words.REMOVED
                      ? ", its removal matured"
                      : "")));
      if (!device.removed) {
        into.addView(
            button("Remove " + device.label + " with the kit", v -> removing(device)));
      }
    }
    for (Notice notice : view.operations) {
      into.addView(
          text(
              Words.notice(notice, view.devices)
                  + Words.when(notice, System.currentTimeMillis())));
      if (notice.contested) {
        into.addView(
            buttons(
                button("Uphold it with the kit", v -> resolving(notice, true)),
                button("Drop it with the kit", v -> resolving(notice, false))));
      }
    }
    if (!own) {
      into.addView(
          text("Once the lost phone's removal matured (the kit's delay), open the restore."));
      into.addView(button("Back to the restore", v -> app.close()));
    }
  }

  private void read() {
    Home home = step.home();
    if (home == null) {
      return;
    }
    byte kit = step.kit;
    app.run(
        new Operation<>(
                "Reading your devices with the kit…",
                (personal, prompts, refused) -> personal.kitView(home, kit, prompts, refused),
                (KitView read) -> {
                  view = read;
                  redraw();
                })
            .refused(refused -> KitStep.refused(app, home, refused)));
  }

  private void removing(Device device) {
    Home home = step.home();
    if (home == null) {
      return;
    }
    app.ask(
        "Remove " + device.label,
        "Your kit signs its removal: it matures after your kit's delay unless "
            + device.label
            + " vetoes it.",
        "Remove",
        () -> remove(home, device));
  }

  private void remove(Home home, Device device) {
    byte kit = step.kit;
    app.run(
        new Operation<>(
                "Removing " + device.label + " with the kit…",
                (personal, prompts, refused) ->
                    personal.removeByKit(home, kit, device.id, prompts, refused),
                (Posted posted) -> {
                  app.say(
                      device.label
                          + "'s removal is open. It matures after your kit's delay"
                          + (own ? "." : "; then open the restore."));
                  read();
                })
            .refused(refused -> KitStep.refused(app, home, refused)));
  }

  /** A contest resolved by the kit, at once, once the user confirms it. */
  private void resolving(Notice notice, boolean upheld) {
    Home home = step.home();
    if (home == null) {
      return;
    }
    app.ask(
        upheld ? "Uphold it" : "Drop it",
        Words.notice(notice)
            + ": your kit signs that it is "
            + (upheld ? "upheld" : "dropped")
            + ", which takes effect at once.",
        upheld ? "Uphold" : "Drop",
        () -> resolve(home, notice.index, upheld));
  }

  private void resolve(Home home, long index, boolean upheld) {
    byte kit = step.kit;
    app.run(
        new Operation<>(
                "Resolving the contest with the kit…",
                (personal, prompts, refused) ->
                    personal.resolveByKit(home, kit, index, upheld, prompts, refused),
                (Posted posted) -> {
                  app.say("Resolved.");
                  read();
                })
            .refused(refused -> KitStep.refused(app, home, refused)));
  }
}
